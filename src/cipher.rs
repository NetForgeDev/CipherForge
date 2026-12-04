use crate::models::Strategy;
use rand::Rng;
use rand::seq::{IndexedRandom, SliceRandom};
use std::collections::HashSet;

#[derive(Clone, Copy)]
enum Bias {
    Aes256,
    Aes128,
    ChaCha,
}

impl Bias {
    fn tag(&self) -> &'static str {
        match self {
            Self::Aes256 => "256",
            Self::Aes128 => "128",
            Self::ChaCha => "cha",
        }
    }

    fn order(&self) -> [&'static str; 3] {
        match self {
            Self::Aes256 => ["256", "128", "cha"],
            Self::Aes128 => ["128", "cha", "256"],
            Self::ChaCha => ["cha", "128", "256"],
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Grouping {
    CipherFirst,
    AuthFirst,
    RsaFirst,
}

impl Grouping {
    fn tag(&self) -> &'static str {
        match self {
            Self::CipherFirst => "Cip",
            Self::AuthFirst => "Auth",
            Self::RsaFirst => "Rsa",
        }
    }
}

#[derive(Clone)]
pub struct CipherDna {
    bias: Bias,
    grouping: Grouping,
    t13_count: usize,
    aead_count: usize,
    tail_ecdhe_idx: Vec<usize>,
    tail_rsa_idx: Vec<usize>,
    shuffle_t13: bool,
}

const TAIL_ECDHE_CBC: [(&str, &str); 3] = [
    (
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
    ),
    (
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    ),
];

const TAIL_STATIC_RSA: [&str; 4] = [
    "TLS_RSA_WITH_AES_256_GCM_SHA384",
    "TLS_RSA_WITH_AES_128_GCM_SHA256",
    "TLS_RSA_WITH_AES_256_CBC_SHA",
    "TLS_RSA_WITH_AES_128_CBC_SHA",
];

fn tls13_suite(fam: &str) -> &'static str {
    match fam {
        "256" => "TLS_AES_256_GCM_SHA384",
        "128" => "TLS_AES_128_GCM_SHA256",
        _ => "TLS_CHACHA20_POLY1305_SHA256",
    }
}

fn aead_pair(fam: &str) -> (&'static str, &'static str) {
    match fam {
        "256" => (
            "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        ),
        "128" => (
            "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
        ),
        _ => (
            "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
        ),
    }
}

fn sample_vec<T: Clone>(items: &[T], k: usize, rng: &mut impl Rng) -> Vec<T> {
    let mut v = items.to_vec();
    v.shuffle(rng);
    v.truncate(k.min(v.len()));
    v
}

fn dedup_join(items: Vec<&str>) -> String {
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(items.len());
    for s in items {
        if seen.insert(s) {
            out.push(s);
        }
    }
    out.join(":")
}

fn push_grouped_pairs(dest: &mut Vec<&'static str>, pairs: &[(&'static str, &'static str)], grouping: Grouping) {
    match grouping {
        Grouping::CipherFirst => {
            for &(ecdsa, rsa) in pairs {
                dest.push(ecdsa);
                dest.push(rsa);
            }
        }
        Grouping::AuthFirst => {
            for &(ecdsa, _) in pairs {
                dest.push(ecdsa);
            }
            for &(_, rsa) in pairs {
                dest.push(rsa);
            }
        }
        Grouping::RsaFirst => {
            for &(ecdsa, rsa) in pairs {
                dest.push(rsa);
                dest.push(ecdsa);
            }
        }
    }
}

fn create_random_dna(rng: &mut impl Rng) -> CipherDna {
    let bias = *[Bias::Aes256, Bias::Aes128, Bias::ChaCha]
        .choose(rng)
        .unwrap();
    let grouping = *[Grouping::CipherFirst, Grouping::AuthFirst, Grouping::RsaFirst]
        .choose(rng)
        .unwrap();
    let t13_count = *[2usize, 3, 3].choose(rng).unwrap();
    let aead_count = *[2usize, 3, 3].choose(rng).unwrap();
    let ecdhe_k = *[0usize, 1, 2, 2, 3].choose(rng).unwrap();
    let rsa_k = if ecdhe_k > 0 || rng.random_bool(0.4) {
        *[0usize, 0, 1, 2, 3].choose(rng).unwrap()
    } else {
        0
    };
    let mut tail_ecdhe_idx = sample_vec(&[0usize, 1, 2], ecdhe_k, rng);
    tail_ecdhe_idx.sort_unstable();
    let mut tail_rsa_idx = sample_vec(&[0usize, 1, 2, 3], rsa_k, rng);
    tail_rsa_idx.sort_unstable();

    CipherDna {
        bias,
        grouping,
        t13_count,
        aead_count,
        tail_ecdhe_idx,
        tail_rsa_idx,
        shuffle_t13: rng.random_bool(0.4),
    }
}

fn mutate_dna(parent: &CipherDna, rng: &mut impl Rng) -> CipherDna {
    let mut dna = parent.clone();
    let mut ops = [0u8, 1, 2, 3, 4, 5];
    ops.shuffle(rng);
    let m_count = rng.random_range(1..=2);
    for op in ops.into_iter().take(m_count) {
        match op {
            0 => {
                let choices: Vec<Grouping> =
                    [Grouping::CipherFirst, Grouping::AuthFirst, Grouping::RsaFirst]
                        .into_iter()
                        .filter(|g| *g != dna.grouping)
                        .collect();
                dna.grouping = *choices.choose(rng).unwrap();
            }
            1 => {
                let choices: Vec<Bias> = [Bias::Aes256, Bias::Aes128, Bias::ChaCha]
                    .into_iter()
                    .filter(|b| b.tag() != dna.bias.tag())
                    .collect();
                dna.bias = *choices.choose(rng).unwrap();
            }
            2 => {
                let delta: isize = if rng.random_bool(0.5) { 1 } else { -1 };
                let k = (dna.tail_ecdhe_idx.len() as isize + delta)
                    .clamp(0, TAIL_ECDHE_CBC.len() as isize) as usize;
                let mut idx = sample_vec(&[0usize, 1, 2], k, rng);
                idx.sort_unstable();
                dna.tail_ecdhe_idx = idx;
            }
            3 => {
                let delta: isize = if rng.random_bool(0.5) { 1 } else { -1 };
                let k = (dna.tail_rsa_idx.len() as isize + delta)
                    .clamp(0, TAIL_STATIC_RSA.len() as isize) as usize;
                let mut idx = sample_vec(&[0usize, 1, 2, 3], k, rng);
                idx.sort_unstable();
                dna.tail_rsa_idx = idx;
            }
            4 => {
                dna.t13_count = if dna.t13_count == 3 { 2 } else { 3 };
                dna.shuffle_t13 = !dna.shuffle_t13;
            }
            _ => {
                dna.aead_count = if dna.aead_count == 3 { 2 } else { 3 };
            }
        }
    }
    dna
}

fn render_dna(dna: &CipherDna, is_mutation: bool, rng: &mut impl Rng) -> (String, String) {
    let order = dna.bias.order();
    let mut t13: Vec<&str> = order[..dna.t13_count]
        .iter()
        .map(|f| tls13_suite(f))
        .collect();
    if dna.shuffle_t13 {
        t13.shuffle(rng);
    }

    let aead_pairs: Vec<_> = order[..dna.aead_count].iter().map(|f| aead_pair(f)).collect();
    let tail_pairs: Vec<_> = dna.tail_ecdhe_idx.iter().map(|&i| TAIL_ECDHE_CBC[i]).collect();

    let mut all = t13;
    push_grouped_pairs(&mut all, &aead_pairs, dna.grouping);
    push_grouped_pairs(&mut all, &tail_pairs, dna.grouping);
    for &i in &dna.tail_rsa_idx {
        all.push(TAIL_STATIC_RSA[i]);
    }

    let joined = dedup_join(all);
    let suite_count = joined.split(':').count();
    let prefix = if is_mutation { "Mut" } else { "Eng" };
    let tag = format!(
        "{prefix}({}|{}|{}s)",
        dna.bias.tag(),
        dna.grouping.tag(),
        suite_count
    );
    (tag, joined)
}

fn gen_semi_python(rng: &mut impl Rng) -> (String, String) {
    let mut all = sample_vec(
        &[
            "TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
        ],
        3,
        rng,
    );
    let pairs = sample_vec(
        &[aead_pair("256"), aead_pair("128"), aead_pair("cha")],
        3,
        rng,
    );
    push_grouped_pairs(&mut all, &pairs, Grouping::CipherFirst);
    let tk = rng.random_range(1..=3);
    let tails = sample_vec(&TAIL_ECDHE_CBC, tk, rng);
    push_grouped_pairs(&mut all, &tails, Grouping::CipherFirst);
    ("Semi-Python".into(), dedup_join(all))
}

fn gen_chrome_style(rng: &mut impl Rng) -> (String, String) {
    let mut t13 = vec![
        "TLS_AES_128_GCM_SHA256",
        "TLS_AES_256_GCM_SHA384",
        "TLS_CHACHA20_POLY1305_SHA256",
    ];
    if rng.random_bool(0.4) {
        t13.swap(1, 2);
    }
    let mut blocks = vec![aead_pair("128"), aead_pair("256"), aead_pair("cha")];
    if rng.random_bool(0.5) {
        blocks.swap(1, 2);
    }
    let mut all = t13;
    push_grouped_pairs(&mut all, &blocks, Grouping::CipherFirst);
    let tail_pool = [
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
    ];
    let tk = rng.random_range(2..=5);
    all.extend(sample_vec(&tail_pool, tk, rng));
    ("Chrome-Like".into(), dedup_join(all))
}

fn gen_firefox_style(rng: &mut impl Rng) -> (String, String) {
    let mut t13 = vec![
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_AES_256_GCM_SHA384",
    ];
    if rng.random_bool(0.35) {
        t13.shuffle(rng);
    }
    let core_pairs = [aead_pair("128"), aead_pair("cha"), aead_pair("256")];
    let grouping = if rng.random_bool(0.5) {
        Grouping::AuthFirst
    } else {
        Grouping::CipherFirst
    };
    let tail_pool = [
        "TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA",
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
        "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
    ];
    let tk = rng.random_range(2..=5);
    let mut all = t13;
    push_grouped_pairs(&mut all, &core_pairs, grouping);
    all.extend(sample_vec(&tail_pool, tk, rng));
    ("Firefox-Like".into(), dedup_join(all))
}

fn gen_mobile_aead(rng: &mut impl Rng) -> (String, String) {
    let k13 = rng.random_range(2..=3);
    let mut all = sample_vec(
        &[
            "TLS_CHACHA20_POLY1305_SHA256",
            "TLS_AES_128_GCM_SHA256",
            "TLS_AES_256_GCM_SHA384",
        ],
        k13,
        rng,
    );
    let kp = rng.random_range(2..=3);
    let pairs = sample_vec(
        &[aead_pair("cha"), aead_pair("128"), aead_pair("256")],
        kp,
        rng,
    );
    push_grouped_pairs(&mut all, &pairs, Grouping::CipherFirst);
    ("Mobile-AEAD".into(), dedup_join(all))
}

fn gen_schannel_style(rng: &mut impl Rng) -> (String, String) {
    let mut all = vec![
        "TLS_AES_256_GCM_SHA384",
        "TLS_AES_128_GCM_SHA256",
        "TLS_CHACHA20_POLY1305_SHA256",
        "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    ];
    if rng.random_bool(0.5) {
        let (ecdsa, rsa) = aead_pair("cha");
        all.push(ecdsa);
        all.push(rsa);
    }
    let tail_pool = [
        "TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256",
        "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256",
        "TLS_RSA_WITH_AES_256_GCM_SHA384",
        "TLS_RSA_WITH_AES_128_GCM_SHA256",
        "TLS_RSA_WITH_AES_256_CBC_SHA",
        "TLS_RSA_WITH_AES_128_CBC_SHA",
    ];
    let tk = rng.random_range(3..=tail_pool.len());
    all.extend(sample_vec(&tail_pool, tk, rng));
    ("Schannel-Like".into(), dedup_join(all))
}

pub fn generate_candidate(
    strategy: Strategy,
    winning_dnas: &[(u64, u64, CipherDna)],
    rng: &mut impl Rng,
) -> (String, String, Option<CipherDna>) {
    let use_engineered = match strategy {
        Strategy::Engineered => true,
        Strategy::Hybrid => rng.random_bool(0.6),
        _ => false,
    };

    if use_engineered {
        if !winning_dnas.is_empty() && rng.random_bool(0.55) {
            let mut sorted = winning_dnas.to_vec();
            sorted.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| b.1.cmp(&a.1)));
            sorted.truncate(3);
            let (_, _, parent) = sorted.choose(rng).unwrap();
            let dna = mutate_dna(parent, rng);
            let (tag, cs) = render_dna(&dna, true, rng);
            return (tag, cs, Some(dna));
        }
        let dna = create_random_dna(rng);
        let (tag, cs) = render_dna(&dna, false, rng);
        return (tag, cs, Some(dna));
    }

    let (tag, cs) = match strategy {
        Strategy::BrowsersOnly => {
            if rng.random_bool(0.5) {
                gen_chrome_style(rng)
            } else {
                gen_firefox_style(rng)
            }
        }
        Strategy::SemiPython => gen_semi_python(rng),
        Strategy::MobileAead => gen_mobile_aead(rng),
        Strategy::Schannel => gen_schannel_style(rng),
        _ => match rng.random_range(0..5) {
            0 => gen_semi_python(rng),
            1 => gen_chrome_style(rng),
            2 => gen_firefox_style(rng),
            3 => gen_mobile_aead(rng),
            _ => gen_schannel_style(rng),
        },
    };
    (tag, cs, None)
}