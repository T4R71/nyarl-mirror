use rand::Rng;
use ratatui::{
    layout::Rect,
    style::{Color, Style},
    text::{Line, Span},
    widgets::Paragraph,
    Frame,
};

pub struct FakeLog {
    lines: Vec<(String, Color)>,
    max_lines: usize,
    tick: u64,
}

impl FakeLog {
    pub fn new(max_lines: usize) -> Self {
        Self {
            lines: Vec::new(),
            max_lines,
            tick: 0,
        }
    }

    pub fn update(&mut self) {
        self.tick = self.tick.saturating_add(1);
        if !self.tick.is_multiple_of(3) {
            return;
        }

        let mut rng = rand::rng();
        let line = random_log_line(&mut rng);
        let color = random_color(&mut rng);

        self.lines.push((line, color));
        if self.lines.len() > self.max_lines {
            self.lines.remove(0);
        }
    }

    pub fn render(&self, f: &mut Frame, area: Rect) {
        let lines: Vec<Line> = self
            .lines
            .iter()
            .map(|(text, color)| {
                Line::from(vec![
                    Span::styled(
                        format!("[{}] ", random_timestamp()),
                        Style::default().fg(Color::Rgb(80, 80, 80)),
                    ),
                    Span::styled(text.clone(), Style::default().fg(*color)),
                ])
            })
            .collect();

        f.render_widget(Paragraph::new(lines), area);
    }
}

fn random_timestamp() -> String {
    let mut rng = rand::rng();
    let h: u8 = rng.random_range(0..24);
    let m: u8 = rng.random_range(0..60);
    let s: u8 = rng.random_range(0..60);
    let ms: u16 = rng.random_range(0..1000);
    format!("{h:02}:{m:02}:{s:02}.{ms:03}")
}

fn random_log_line(rng: &mut impl Rng) -> String {
    let verbs = [
        "initializing",
        "loading",
        "parsing",
        "buffering",
        "flushing",
        "indexing",
        "compiling",
        "linking",
        "resolving",
        "fetching",
        "caching",
        "serializing",
        "deserializing",
        "allocating",
        "deallocating",
        "scanning",
        "probing",
        "negotiating",
        "handshaking",
        "broadcasting",
        "replicating",
        "sharding",
        "routing",
        "balancing",
        "throttling",
    ];
    let nouns = [
        "stack frame",
        "heap segment",
        "page table",
        "ring buffer",
        "socket pair",
        "mutex guard",
        "semaphore",
        "file descriptor",
        "inode",
        "superblock",
        "packet queue",
        "routing table",
        "arp cache",
        "dns resolver",
        "tls session",
        "jwt token",
        "oauth flow",
        "api gateway",
        "load balancer",
        "circuit breaker",
        "thread pool",
        "coroutine",
        "futex",
        "event loop",
        "signal handler",
    ];
    let suffixes = [
        "",
        "",
        "",
        "",
        " ... ok",
        " ... done",
        " ... skipped",
        " ... timeout",
        " ... retry",
        " ... failed (ignored)",
        " ... 200 OK",
        " ... 404",
        " ... 0xDEAD",
        " ... EAGAIN",
        " ... ENOENT",
        " ... EPIPE",
    ];

    let verb = *verbs
        .get(rng.random_range(0..verbs.len()))
        .expect("verbs non-empty");
    let noun = *nouns
        .get(rng.random_range(0..nouns.len()))
        .expect("nouns non-empty");
    let suffix = *suffixes
        .get(rng.random_range(0..suffixes.len()))
        .expect("suffixes non-empty");

    let mut s = format!("{verb} {noun}");

    if rng.random_bool(0.3) {
        let hex: String = (0..4)
            .map(|_| format!("{:02x}", rng.random_range(0u8..=255)))
            .collect::<Vec<_>>()
            .join("");
        s.push_str(&format!(" [0x{hex}]"));
    }

    if rng.random_bool(0.2) {
        let ms: u16 = rng.random_range(1..5000);
        s.push_str(&format!(" ({ms}ms)"));
    }

    s.push_str(suffix);
    s
}

fn random_color(rng: &mut impl Rng) -> Color {
    let palette = [
        Color::Rgb(150, 150, 150),
        Color::Rgb(100, 180, 100),
        Color::Rgb(180, 180, 100),
        Color::Rgb(100, 160, 200),
        Color::Rgb(200, 140, 100),
        Color::Rgb(160, 120, 180),
        Color::Rgb(120, 180, 180),
    ];
    *palette
        .get(rng.random_range(0..palette.len()))
        .expect("palette non-empty")
}
