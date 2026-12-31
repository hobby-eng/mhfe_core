//! AUD-017 probe: one request a line on stdin (tab-separated, texts in hex), one answer a line.
use mhfe_core::password_check::{Check, check_word};
use mhfe_core::repair::{Card, Repaired};
use mhfe_core::wallet_check::Seed;
use mhfe_core::*;
use std::collections::HashMap;
use std::io::{BufRead, Write};
use std::ops::ControlFlow::{self, Break, Continue};

fn unhex(s: &str) -> Vec<u8> {
    (0..s.len()).step_by(2).map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap()).collect()
}
fn hex(b: &[u8]) -> String {
    b.iter().map(|b| format!("{b:02x}")).collect()
}
fn txt(s: &str) -> String {
    String::from_utf8(unhex(s)).unwrap()
}
/// Recorded keys by salt, or with none a keyed stand-in: SHA-like mixing is left to the caller.
struct Engine {
    keys: HashMap<Vec<u8>, Vec<u8>>,
    log: Vec<String>,
    fail_at: usize,
}
impl Argon2Engine for Engine {
    fn argon2id(&mut self, p: &[u8], s: &[u8; 16], m: u32, t: u32, k: &mut [u8; 32]) -> Result<(), Error> {
        self.log.push(format!("{}:{}:{m}:{t}", hex(p), hex(s)));
        if self.log.len() == self.fail_at {
            return Err(Error::Argon2Failed { code: -7 });
        }
        match self.keys.get(&s[..]) {
            Some(key) => k.copy_from_slice(key),
            // An FNV-style tag of every input, which the reference computes too.
            None => {
                let mut h: u64 = 0xcbf29ce484222325;
                for b in p.iter().chain(s).chain(&m.to_be_bytes()).chain(&t.to_be_bytes()) {
                    h = (h ^ u64::from(*b)).wrapping_mul(0x100000001b3);
                }
                for c in k.chunks_mut(8) {
                    h = (h ^ (h >> 29)).wrapping_mul(0x9E3779B97F4A7C15);
                    c.copy_from_slice(&h.to_be_bytes());
                }
            }
        }
        Ok(())
    }
}
fn opt(s: &str) -> Option<usize> {
    (s != "-").then(|| s.parse().unwrap())
}
fn suite(s: &str) -> Option<Suite> {
    match s {
        "3" => Some(Suite::TwentyFourWords),
        "4" => Some(Suite::SameLength),
        _ => None,
    }
}
fn stop(at: usize, n: usize) -> ControlFlow<()> {
    if at == n { Break(()) } else { Continue(()) }
}
fn answer(f: &[&str], keys: &mut HashMap<Vec<u8>, Vec<u8>>) -> String {
    match f[0] {
        "key" => {
            keys.insert(unhex(f[1]), unhex(f[2]));
            "ok".into()
        }
        "nokeys" => {
            keys.clear();
            "ok".into()
        }
        "read" => match Phrase::read(&txt(f[1])) {
            Ok(p) => format!("{} {}", p.words(), p.as_str()),
            Err(e) => format!("{e:?}"),
        },
        "word" => format!("{:?}", Phrase::read_word(&txt(f[1]))),
        "ent" => match Phrase::from_entropy(&unhex(f[1])) {
            Ok(p) => format!("{} {}", p.as_str(), p.other_detected_lengths().unwrap().iter().map(|n| n.to_string()).collect::<Vec<_>>().join(",")),
            Err(e) => format!("{e:?}"),
        },
        "pw" => match Password::new(&txt(f[1])) {
            Ok(p) => p.read(hex),
            Err(e) => format!("{e:?}"),
        },
        "work" => match WorkFactor::new(f[1].parse().unwrap(), f[2].parse().unwrap()) {
            Ok(w) => format!("{} {}", w.memory_kib(), w.passes()),
            Err(e) => format!("{e:?}"),
        },
        // enc suite pim mem password phrase break_round break_unchecked fail_at
        "enc" => {
            let work = WorkFactor::new(f[2].parse().unwrap(), f[3].parse().unwrap()).unwrap();
            let e = Engine { keys: keys.clone(), log: vec![], fail_at: f[8].parse().unwrap() };
            let mut c = Mhfe::with_engine(work, e);
            let (b, u): (usize, usize) = (f[6].parse().unwrap(), f[7].parse().unwrap());
            let events = std::cell::RefCell::new(String::new());
            let r = c.encrypt(
                &Phrase::read(&txt(f[5])).unwrap(),
                &Password::new(&txt(f[4])).unwrap(),
                suite(f[1]).unwrap(),
                &mut |n, of| {
                    events.borrow_mut().push_str(&format!("{n}/{of},"));
                    stop(n as usize, b)
                },
                &mut |p| {
                    events.borrow_mut().push_str(&format!("[{}],", p.as_str()));
                    stop(1, u)
                },
            );
            let r = match r {
                Ok(Continue(p)) => p.as_str().to_owned(),
                Ok(Break(())) => "Break".into(),
                Err(e) => format!("{e:?}"),
            };
            format!("{r}|{}|{}", events.into_inner(), c.engine().log.join(","))
        }
        // dec pim mem password container stated suite break_round fail_at restated
        "dec" => {
            let work = WorkFactor::new(f[1].parse().unwrap(), f[2].parse().unwrap()).unwrap();
            let e = Engine { keys: keys.clone(), log: vec![], fail_at: f[8].parse().unwrap() };
            let mut c = Mhfe::with_engine(work, e);
            let b: usize = f[7].parse().unwrap();
            let mut events = String::new();
            let r = c.decrypt(
                &Phrase::read(&txt(f[4])).unwrap(),
                &Password::new(&txt(f[3])).unwrap(),
                opt(f[5]),
                suite(f[6]),
                &mut |n, of| {
                    events.push_str(&format!("{n}/{of},"));
                    stop(n as usize, b)
                },
            );
            let r = match r {
                Ok(Break(())) => "Break".into(),
                Err(e) => format!("{e:?}"),
                Ok(Continue(r)) => {
                    let read = match r.readings(opt(f[9])) {
                        Ok(v) => v.iter().map(|r| format!("{}:{}:{}", r.phrase().words(), r.is_verified(), r.phrase().as_str())).collect::<Vec<_>>().join(";"),
                        Err(e) => format!("{e:?}"),
                    };
                    format!("{}#{:?}#{read}", if r.suite() == Suite::SameLength { 4 } else { 3 }, r.detected_lengths())
                }
            };
            format!("{r}|{events}|{}", c.engine().log.join(","))
        }
        "card" => match Card::new(&Phrase::read(&txt(f[1])).unwrap(), f[2].parse().unwrap()) {
            Ok(c) => c.as_str().into(),
            Err(e) => format!("{e:?}"),
        },
        "repair" => match Repaired::of(&txt(f[1]), &txt(f[2])) {
            Ok(r) => format!("{}|{}", r.container().as_str(), r.changes().map(|c| format!("{}:{}:{}:{}", c.on_card(), c.position(), c.read().unwrap_or("?"), c.word())).collect::<Vec<_>>().join(",")),
            Err(e) => format!("{e:?}"),
        },
        "seed" => match Seed::derive(&Phrase::read(&txt(f[1])).unwrap(), &txt(f[2])) {
            Ok(s) => format!("{} {:?}", hex(s.as_bytes()), s.passes()),
            Err(e) => format!("{e:?}"),
        },
        "check" => match Check::of(&txt(f[1])) {
            Check::Fits => "Fits".into(),
            Check::OneErased { position, word } => format!("{position} {word}"),
            Check::Mismatch { candidates } => candidates.join(" "),
            Check::NotApplicable => "NotApplicable".into(),
        },
        "cw" => format!("{:?}", check_word(&[1, 2, 3, 4, 5].map(|i| f[i].parse().unwrap()))),
        "native" => {
            let kib: u32 = f[1].parse().unwrap();
            let mut e = NativeArgon2::new(kib).unwrap();
            let mut k = [0; 32];
            e.argon2id(&unhex(f[3]), &unhex(f[4]).try_into().unwrap(), kib, f[2].parse().unwrap(), &mut k).unwrap();
            hex(&k)
        }
        other => panic!("{other}"),
    }
}
/// Every refusal with no page left for a secret: which of two causes is named.
fn oom() {
    use mhfe_core::protect::Secret;
    let z24 = format!("{}art", "abandon ".repeat(23));
    let p24 = Phrase::read(&z24).unwrap();
    let p12 = Phrase::from_entropy(&[0; 16]).unwrap();
    let pw = Password::new("public").unwrap();
    let eng = || Engine { keys: HashMap::new(), log: Vec::new(), fail_at: 0 };
    let go = &mut |_: u32, _: u32| Continue(());
    let mut c = Mhfe::with_engine(WorkFactor::default(), eng());
    let rec = c.decrypt(&p24, &pw, None, None, go).unwrap().continue_value().unwrap();
    println!("warm {:?}", rec.detected_lengths());
    let bad = z24.replace("art", "abandon");
    let long = "a".repeat(2000);
    let mut out: Vec<(&str, String)> = Vec::with_capacity(64);
    let mut taken: Vec<Secret> = Vec::with_capacity(200_000);
    taken.extend((0..64).map(|_| Secret::with_capacity(1)));
    let mut buf = Vec::<u8>::with_capacity(1 << 20);
    buf.push(1);
    unsafe {
        let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
        let pages: u64 = statm.split(' ').next().unwrap().parse().unwrap();
        let lim = libc::rlimit { rlim_cur: pages * 4096, rlim_max: pages * 4096 };
        assert_eq!(libc::setrlimit(libc::RLIMIT_AS, &lim), 0);
    }
    while let Ok(s) = Secret::try_with_capacity(1) {
        taken.push(s);
    }
    macro_rules! say { ($n:expr, $e:expr) => { out.push(($n, format!("{:?}", $e))) } }
    say!("read count", Phrase::read("a b").err());
    say!("read unknown", Phrase::read(&z24.replacen("abandon", "zz", 1)).err());
    say!("read checksum", Phrase::read(&bad).err());
    say!("read good", Phrase::read(&z24).err());
    say!("entropy 15", Phrase::from_entropy(&[0; 15]).err());
    say!("entropy 16", Phrase::from_entropy(&[0; 16]).err());
    say!("others", p24.other_detected_lengths().err());
    say!("pw forbidden", Password::new("a\n").err());
    say!("pw unassigned", Password::new("\u{378}").err());
    say!("pw empty", Password::new("").err());
    say!("pw long", Password::new(&long).err());
    say!("pw good", Password::new("a").err());
    say!("card 3", Card::new(&p24, 3).err());
    say!("card 2", Card::new(&p24, 2).err());
    say!("repair container", Repaired::of("a", "a").err());
    say!("repair card", Repaired::of(&z24, "a").err());
    say!("repair good", Repaired::of(&z24, "a a").err());
    say!("seed", Seed::derive(&p24, "").err());
    say!("enc 24 in suite 4", c.encrypt(&p24, &pw, Suite::SameLength, go, &mut |_| Continue(())).err());
    say!("enc", c.encrypt(&p24, &pw, Suite::TwentyFourWords, go, &mut |_| Continue(())).err());
    say!("dec suite", c.decrypt(&p12, &pw, Some(13), Some(Suite::TwentyFourWords), go).err());
    say!("dec count", c.decrypt(&p12, &pw, Some(13), None, go).err());
    say!("dec length", c.decrypt(&p12, &pw, Some(15), None, go).err());
    say!("dec", c.decrypt(&p12, &pw, None, None, go).err());
    say!("readings 13", rec.readings(Some(13)).err());
    say!("readings 12", rec.readings(Some(12)).err());
    say!("readings", rec.readings(None).err());
    // One page more each time: where encryption stops, and whether the container was shown.
    let mut steps = Vec::with_capacity(64);
    loop {
        let (mut rounds, mut shown) = (0u32, false);
        let r = c.encrypt(&p12, &pw, Suite::TwentyFourWords, &mut |n, _| { rounds = n; Continue(()) }, &mut |_| { shown = true; Continue(()) });
        let done = matches!(r, Ok(Continue(_)));
        steps.push((rounds, shown, r.err()));
        if done { break }
        drop(taken.pop().unwrap());
    }
    drop(taken);
    for (n, r) in out { println!("{n}: {r}") }
    println!("encrypt, one page more each time: {steps:?}");
}
fn main() {
    if std::env::args().nth(1).as_deref() == Some("oom") {
        return std::thread::spawn(oom).join().unwrap();
    }
    let mut keys = HashMap::new();
    let mut out = std::io::BufWriter::new(std::io::stdout().lock());
    for line in std::io::stdin().lock().lines() {
        let line = line.unwrap();
        let a = answer(&line.split('\t').collect::<Vec<_>>(), &mut keys);
        writeln!(out, "{a}").unwrap();
    }
}
