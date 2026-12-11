//! The helper's output: `@evt` lines on stderr (ipadecrypt `device/events.go` and
//! `decrypt_device.go` `HandleEvent`) and framed Mach-O records on stdout
//! (`parseFrames`).

use std::collections::BTreeMap;
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::AsyncWrite;

/// One `@evt event=<name> key=value ...` line.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Event {
    /// The `event` attribute.
    pub name: String,
    /// Every attribute, including `event`.
    pub attrs: BTreeMap<String, String>,
}

impl Event {
    /// The attribute `key`, or "".
    #[must_use]
    pub fn attr(&self, key: &str) -> &str {
        self.attrs.get(key).map_or("", String::as_str)
    }
}

/// Parses an `@evt` line; values may be double-quoted to hold spaces (`ParseEvent`).
#[must_use]
pub fn parse_event(line: &str) -> Option<Event> {
    let rest = line.trim().strip_prefix("@evt ")?;
    let mut attrs = BTreeMap::new();
    for token in split_tokens(rest) {
        let Some((key, value)) = token.split_once('=').filter(|(key, _)| !key.is_empty()) else {
            continue;
        };
        let value = if value.len() >= 2 && value.starts_with('"') && value.ends_with('"') {
            &value[1..value.len() - 1]
        } else {
            value
        };
        attrs.insert(key.to_owned(), value.to_owned());
    }
    Some(Event {
        name: attrs.get("event").cloned().unwrap_or_default(),
        attrs,
    })
}

/// Splits on spaces outside double quotes, keeping the quotes (`splitTokens`).
fn split_tokens(text: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for ch in text.chars() {
        match ch {
            '"' => {
                quoted = !quoted;
                current.push(ch);
            }
            ' ' if !quoted => {
                if !current.is_empty() {
                    out.push(std::mem::take(&mut current));
                }
            }
            _ => current.push(ch),
        }
    }
    if !current.is_empty() {
        out.push(current);
    }
    out
}

/// What one event changes in the progress display (`helperUpdate`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Update {
    /// A status line to replace the current one.
    pub spin: String,
    /// A line to print.
    pub note: String,
}

/// Counts the images the helper dumped (`helperProgress`).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Progress {
    total: u64,
    main: u64,
    frameworks: u64,
    other: u64,
}

impl Progress {
    /// Renders one helper event (`HandleEvent`): mostly its `msg`, with status updates
    /// for the stages and counters for dumped images.
    pub fn handle(&mut self, event: &Event) -> Update {
        let mut update = Update {
            note: event.attr("msg").to_owned(),
            ..Update::default()
        };
        let base = |path: &str| path.rsplit('/').next().unwrap_or(path).to_owned();
        match event.name.as_str() {
            "bundle.begin" => {
                update.note.clear();
                update.spin = format!("decrypting {}", base(event.attr("src")));
            }
            "dyld.resuming" => {
                update.note.clear();
                "running target".clone_into(&mut update.spin);
            }
            "image.begin" => {
                update.note.clear();
                update.spin = format!("decrypting {}", event.attr("name"));
            }
            "pack.begin" => {
                update.note.clear();
                let ipa = event.attr("ipa");
                update.spin = if ipa == "-" {
                    "packaging IPA → stdout".to_owned()
                } else {
                    format!("packaging IPA → {}", base(ipa))
                };
            }
            "image.done" => {
                self.total += 1;
                match event.attr("kind") {
                    "main" => self.main += 1,
                    "framework" => self.frameworks += 1,
                    _ => self.other += 1,
                }
                update.spin = format!("decrypted {} image(s)", self.total);
            }
            "bundle.done" if event.attr("extras") == "0" => update.note.clear(),
            "dyld.trapped" if event.attr("exception") == "EXC_BREAKPOINT" => update.note.clear(),
            "target.csflags"
            | "patch.scan_skipped"
            | "patch.skipped"
            | "patch.dyld_base_diff"
            | "dyld.settled"
            | "dyld.fault_skip"
            | "dyld.pac_stripped"
            | "staging.begin"
            | "done" => update.note.clear(),
            // Any other event shows its `msg` (or, without one, its attributes below).
            _ => {}
        }
        // An event without `msg` is shown with its attributes so nothing is lost.
        if update.note.is_empty() && update.spin.is_empty() && event.attr("msg").is_empty() {
            let mut parts = vec![format!("event={}", event.name)];
            for (key, value) in &event.attrs {
                if key != "event" && key != "level" {
                    parts.push(format!("{key}={value:?}"));
                }
            }
            update.note = parts.join(" ");
        }
        update
    }

    /// The final count (`Summary`).
    #[must_use]
    pub fn summary(&self) -> String {
        let summary = format!(
            "decrypted {} image(s): {} main, {} framework",
            self.total, self.main, self.frameworks
        );
        if self.other > 0 {
            return format!("{summary}, {} other", self.other);
        }
        summary
    }
}

/// Collects the helper's `--execs-only` stdout: records of `[u32be path length][path]
/// [u64be size][size bytes]` (`parseFrames`), as an [`AsyncWrite`] the SSH stream feeds.
#[derive(Default)]
pub(crate) struct Frames {
    buffer: Vec<u8>,
    /// The record being read: its path and size, once the header is complete.
    current: Option<(String, usize)>,
    /// The decrypted Mach-Os by IPA path.
    pub(crate) records: BTreeMap<String, Vec<u8>>,
}

impl Frames {
    fn feed(&mut self, data: &[u8]) -> io::Result<()> {
        self.buffer.extend_from_slice(data);
        loop {
            if let Some((path, size)) = &self.current {
                if self.buffer.len() < *size {
                    return Ok(());
                }
                let body: Vec<u8> = self.buffer.drain(..*size).collect();
                self.records.insert(path.clone(), body);
                self.current = None;
                continue;
            }
            if self.buffer.len() < 4 {
                return Ok(());
            }
            let path_len =
                u32::from_be_bytes(self.buffer[..4].try_into().expect("four bytes")) as usize;
            if path_len == 0 || path_len > 4096 {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid frame path length: {path_len}"),
                ));
            }
            if self.buffer.len() < 4 + path_len + 8 {
                return Ok(());
            }
            let path = String::from_utf8_lossy(&self.buffer[4..4 + path_len]).into_owned();
            let size = u64::from_be_bytes(
                self.buffer[4 + path_len..12 + path_len]
                    .try_into()
                    .expect("eight bytes"),
            );
            // Go reads the size as int64 and rejects a negative one.
            let size = i64::try_from(size)
                .ok()
                .and_then(|size| usize::try_from(size).ok())
                .ok_or_else(|| {
                    io::Error::new(
                        io::ErrorKind::InvalidData,
                        format!("negative frame size: {size}"),
                    )
                })?;
            self.buffer.drain(..12 + path_len);
            self.current = Some((path, size));
        }
    }

    /// Fails when the stream ended inside a record.
    pub(crate) fn finish(&self) -> io::Result<()> {
        if self.current.is_some() || !self.buffer.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "helper output ended inside a frame",
            ));
        }
        Ok(())
    }
}

impl AsyncWrite for Frames {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(self.get_mut().feed(data).map(|()| data.len()))
    }

    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}
