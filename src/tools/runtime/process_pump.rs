use crate::config::RedactionConfig;
use std::io::{BufReader, Read, Write};
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

pub(crate) struct PumpedChild {
    pub(crate) child: Child,
    last_output: Arc<Mutex<Instant>>,
    stdout: OutputReader,
    stderr: OutputReader,
    /// Second handles on the two pipes, see `keep_empty`
    #[cfg(unix)]
    pipes: [Option<std::os::fd::OwnedFd>; 2],
}

struct OutputReader {
    thread: JoinHandle<()>,
    /// None once `finish` has taken it. The thread then only keeps the pipe empty.
    output: Arc<Mutex<Option<Vec<u8>>>>,
}

impl OutputReader {
    fn take(&self) -> String {
        let output = self
            .output
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .take();
        String::from_utf8_lossy(&output.unwrap_or_default()).into_owned()
    }
}

impl PumpedChild {
    pub(crate) fn last_output_age(&self) -> Duration {
        self.last_output
            .lock()
            .unwrap_or_else(|error| error.into_inner())
            .elapsed()
    }

    /// Kills the child and what it started. They have no process group of their own,
    /// because they would lose Ctrl-C and could not ask for a password in the terminal.
    pub(crate) fn kill_tree(&mut self) {
        #[cfg(unix)]
        let started = descendants(self.child.id());
        let _ = self.child.kill();
        #[cfg(unix)]
        for pid in started {
            // SAFETY: kill has no memory effects. The process was just seen below our child.
            unsafe { libc::kill(pid, libc::SIGKILL) };
        }
        let _ = self.child.wait();
    }

    /// Returns the output, once the child has ended. A background process that the child
    /// left can hold the pipes open for hours, so a short silence counts as the end too.
    pub(crate) fn finish(self) -> (String, String) {
        let start = Instant::now();
        while !(self.stdout.thread.is_finished() && self.stderr.thread.is_finished())
            && start.elapsed().min(self.last_output_age()) < Duration::from_millis(500)
            && start.elapsed() < Duration::from_secs(2)
        {
            std::thread::sleep(Duration::from_millis(5));
        }
        #[cfg(unix)]
        for (reader, pipe) in [&self.stdout, &self.stderr].into_iter().zip(self.pipes) {
            if let Some(pipe) = pipe
                && !reader.thread.is_finished()
            {
                keep_empty(pipe);
            }
        }
        (self.stdout.take(), self.stderr.take())
    }
}

#[cfg(unix)]
fn descendants(root: u32) -> Vec<libc::pid_t> {
    let mut found = vec![root as libc::pid_t];
    let mut next = 0;
    while let Some(parent) = found.get(next) {
        // Not `ps`: it is setuid on macOS, so it does not run in a sandbox
        let pgrep = std::process::Command::new("pgrep")
            .args(["-P", &parent.to_string()])
            .output();
        let children = pgrep.map(|output| output.stdout).unwrap_or_default();
        let children = String::from_utf8_lossy(&children);
        found.extend(children.lines().filter_map(|pid| pid.trim().parse::<libc::pid_t>().ok()));
        next += 1;
    }
    found.split_off(1)
}

/// Leaves a `cat` that reads the pipe until its last writer ends. Without a reader, a
/// background server would fail or die at its first output after nsh has exited.
#[cfg(unix)]
pub(crate) fn keep_empty(pipe: std::os::fd::OwnedFd) {
    use std::os::fd::AsRawFd;
    use std::os::unix::process::CommandExt;

    // The pipes of tokio do not wait for data, and `cat` would take that for an error
    // SAFETY: fcntl only gets and sets the flags of a descriptor that is open here.
    unsafe {
        let flags = libc::fcntl(pipe.as_raw_fd(), libc::F_GETFL);
        libc::fcntl(pipe.as_raw_fd(), libc::F_SETFL, flags & !libc::O_NONBLOCK);
    }
    let _ = std::process::Command::new("cat")
        .stdin(pipe)
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .process_group(0)
        .spawn();
}

#[cfg(unix)]
pub(crate) fn second_handle(pipe: Option<&impl std::os::fd::AsFd>) -> Option<std::os::fd::OwnedFd> {
    pipe?.as_fd().try_clone_to_owned().ok()
}

pub(crate) fn attach_output_pumps(
    mut child: Child,
    redaction: &RedactionConfig,
    echo_output: bool,
) -> PumpedChild {
    let last_output = Arc::new(Mutex::new(Instant::now()));
    #[cfg(unix)]
    let pipes = [
        second_handle(child.stdout.as_ref()),
        second_handle(child.stderr.as_ref()),
    ];
    let stdout = spawn_output_reader(
        child.stdout.take(),
        redaction.clone(),
        echo_output,
        Arc::clone(&last_output),
    );
    let stderr = spawn_output_reader(
        child.stderr.take(),
        redaction.clone(),
        echo_output,
        Arc::clone(&last_output),
    );

    PumpedChild {
        child,
        last_output,
        stdout,
        stderr,
        #[cfg(unix)]
        pipes,
    }
}

fn spawn_output_reader<R>(
    pipe: Option<R>,
    redaction: RedactionConfig,
    echo_output: bool,
    last_output: Arc<Mutex<Instant>>,
) -> OutputReader
where
    R: Read + Send + 'static,
{
    let output = Arc::new(Mutex::new(Some(Vec::new())));
    let shared = Arc::clone(&output);
    let thread = std::thread::spawn(move || {
        if let Some(pipe) = pipe {
            let mut reader = BufReader::new(pipe);
            let mut buf = [0u8; 4096];
            // Buffer for incomplete trailing UTF-8 bytes across read() calls
            let mut utf8_remainder: Vec<u8> = Vec::new();
            loop {
                match reader.read(&mut buf) {
                    Ok(0) => break,
                    Ok(n) => {
                        let mut output = shared.lock().unwrap_or_else(|error| error.into_inner());
                        let Some(accumulated) = output.as_mut() else {
                            continue;
                        };
                        if echo_output {
                            // Prepend any leftover bytes from previous chunk
                            let mut full_chunk = std::mem::take(&mut utf8_remainder);
                            full_chunk.extend_from_slice(&buf[..n]);
                            // Find the last valid UTF-8 boundary
                            match std::str::from_utf8(&full_chunk) {
                                Ok(valid) => {
                                    let redacted =
                                        crate::redact::redact_secrets(valid, &redaction);
                                    let _ = std::io::stderr().write_all(redacted.as_bytes());
                                    let _ = std::io::stderr().flush();
                                }
                                Err(e) => {
                                    let valid_up_to = e.valid_up_to();
                                    if valid_up_to > 0 {
                                        // SAFETY: from_utf8 confirmed valid up to this index
                                        let valid =
                                            unsafe { std::str::from_utf8_unchecked(&full_chunk[..valid_up_to]) };
                                        let redacted =
                                            crate::redact::redact_secrets(valid, &redaction);
                                        let _ = std::io::stderr().write_all(redacted.as_bytes());
                                        let _ = std::io::stderr().flush();
                                    }
                                    if e.error_len().is_some() {
                                        // Genuinely invalid byte (not incomplete) — skip it
                                        // and keep the rest for next iteration
                                        let skip = valid_up_to + e.error_len().unwrap();
                                        utf8_remainder = full_chunk[skip..].to_vec();
                                    } else {
                                        // Incomplete trailing bytes — buffer for next read
                                        utf8_remainder = full_chunk[valid_up_to..].to_vec();
                                    }
                                }
                            }
                        }
                        accumulated.extend_from_slice(&buf[..n]);
                        *last_output
                            .lock()
                            .unwrap_or_else(|error| error.into_inner()) = Instant::now();
                    }
                    Err(_) => break,
                }
            }
            // Flush any remaining bytes
            if echo_output && !utf8_remainder.is_empty() {
                let chunk = String::from_utf8_lossy(&utf8_remainder);
                let redacted = crate::redact::redact_secrets(&chunk, &redaction);
                let _ = std::io::stderr().write_all(redacted.as_bytes());
                let _ = std::io::stderr().flush();
            }
        }
    });
    OutputReader { thread, output }
}

#[cfg(test)]
mod tests {
    #[cfg(unix)]
    use super::{attach_output_pumps, keep_empty};
    use super::spawn_output_reader;
    use crate::config::RedactionConfig;
    use std::io::Cursor;
    use std::sync::{Arc, Mutex};
    use std::time::{Duration, Instant};

    #[test]
    fn spawn_output_reader_collects_output_and_updates_activity_time() {
        let last_output = Arc::new(Mutex::new(Instant::now() - Duration::from_secs(60)));
        let reader = spawn_output_reader(
            Some(Cursor::new(b"hello world".to_vec())),
            RedactionConfig::default(),
            false,
            Arc::clone(&last_output),
        );

        let output = Arc::clone(&reader.output);
        reader.thread.join().unwrap();

        assert_eq!(output.lock().unwrap().as_deref(), Some(&b"hello world"[..]));
        assert!(last_output.lock().unwrap().elapsed() < Duration::from_secs(5));
    }

    #[cfg(unix)]
    #[test]
    fn finish_does_not_wait_for_a_background_process() {
        let mut child = std::process::Command::new("sh")
            .args(["-c", "sleep 8 & echo $!; echo oops >&2"])
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        child.wait().unwrap();
        let pumped = attach_output_pumps(child, &RedactionConfig::default(), false);

        let start = Instant::now();
        let (stdout, stderr) = pumped.finish();

        assert!(start.elapsed() < Duration::from_secs(2), "{:?}", start.elapsed());
        assert_eq!(stderr, "oops\n");
        let pid: i32 = stdout.trim().parse().unwrap();
        // SAFETY: the test started this process. It has to be alive, and must not outlive the test.
        assert_eq!(unsafe { libc::kill(pid, libc::SIGKILL) }, 0, "sleep is gone");
    }

    #[cfg(unix)]
    #[test]
    fn a_background_process_can_go_on_printing_without_nsh() {
        let dir = tempfile::tempdir().unwrap();
        let end = dir.path().join("end");
        let script = format!("sleep 0.3; echo one; echo two; touch '{}'", end.display());
        let mut child = std::process::Command::new("sh")
            .args(["-c", &script])
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        keep_empty(child.stdout.take().unwrap().into());

        let status = child.wait().unwrap();
        assert!(status.success() && end.exists(), "{status}");
    }

    #[test]
    fn spawn_output_reader_without_pipe_returns_empty_output() {
        let last_output = Arc::new(Mutex::new(Instant::now()));
        let reader = spawn_output_reader::<Cursor<Vec<u8>>>(
            None,
            RedactionConfig::default(),
            false,
            last_output,
        );

        assert_eq!(reader.take(), "");
    }
}
