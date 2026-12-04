use serde_json::Value;
use std::path::PathBuf;

pub const APP_VERSION: &str = env!("CARGO_PKG_VERSION");
pub const GITHUB_REPO_URL: &str = "https://github.com/NetForgeDev/CipherForge";
pub const GITHUB_RELEASES_URL: &str =
    "https://github.com/NetForgeDev/CipherForge/releases/latest";
pub const GITHUB_API_LATEST: &str =
    "https://api.github.com/repos/NetForgeDev/CipherForge/releases/latest";
pub const XRAY_FORK_URL: &str = "https://github.com/patterniha/Xray-core/releases";
pub const XRAY_API_LATEST: &str =
    "https://api.github.com/repos/patterniha/Xray-core/releases/latest";

pub const DEFAULT_FINALMASK_STR: &str = r#"{"tcp":[{"type":"fragment","settings":{"packets":"tlshello","lengths":["0","104","1"],"delays":["0"],"maxSplit":"0"}},{"type":"fragment","settings":{"packets":"1-1","lengths":["114","1"],"delays":["1"],"maxSplit":"11"}}]}"#;

pub const REFERENCE_CIPHER: &str = "TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256:TLS_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384:TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256:TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256:TLS_ECDHE_ECDSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA:TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256:TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256";

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Engineered,
    Hybrid,
    AllTemplates,
    BrowsersOnly,
    SemiPython,
    MobileAead,
    Schannel,
}

impl Strategy {
    pub const ALL: [Self; 7] = [
        Self::Engineered,
        Self::Hybrid,
        Self::AllTemplates,
        Self::BrowsersOnly,
        Self::SemiPython,
        Self::MobileAead,
        Self::Schannel,
    ];

    pub fn label(&self) -> &'static str {
        match self {
            Self::Engineered => "From-Scratch Engineered (Rule-Based + Mutation)",
            Self::Hybrid => "Hybrid (Engineered + Standard Templates)",
            Self::AllTemplates => "All Standard Templates (Smart Mix)",
            Self::BrowsersOnly => "Browsers Only (Chrome / Firefox)",
            Self::SemiPython => "Semi-Python (Classic F&F Style)",
            Self::MobileAead => "Mobile Pure-AEAD (Compact)",
            Self::Schannel => "Windows Schannel (Enterprise)",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum EndpointPreset {
    WorkerSafe,
    CloudflareDirect,
    Custom,
}

impl EndpointPreset {
    pub const ALL: [Self; 3] = [Self::WorkerSafe, Self::CloudflareDirect, Self::Custom];

    pub fn label(&self) -> &'static str {
        match self {
            Self::WorkerSafe => "Worker-Safe (Non-Cloudflare)",
            Self::CloudflareDirect => "Cloudflare (Direct / VPS)",
            Self::Custom => "Custom Endpoints",
        }
    }

    pub fn urls(&self) -> Option<(&'static str, &'static str, &'static str)> {
        match self {
            Self::WorkerSafe => Some((
                "https://www.gstatic.com/generate_204",
                "https://ajax.googleapis.com/ajax/libs/jquery/3.7.1/jquery.min.js",
                "https://postman-echo.com/post",
            )),
            Self::CloudflareDirect => Some((
                "https://cp.cloudflare.com/generate_204",
                "https://speed.cloudflare.com/__down?bytes=100000",
                "https://speed.cloudflare.com/__up",
            )),
            Self::Custom => None,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ActiveTab {
    Console,
    Results,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum ResultSort {
    BestPing,
    BestUpload,
    BestDownload,
    OrderFound,
}

#[derive(Clone, Copy)]
pub enum LogLevel {
    Info,
    Pass,
    Fail,
    Warn,
    Cipher,
}

#[derive(Clone)]
pub struct LogEntry {
    pub time: String,
    pub text: String,
    pub level: LogLevel,
}

#[derive(Clone)]
pub struct WorkingResult {
    pub index: usize,
    pub tag: String,
    pub ping_ms: u64,
    pub dl_kbps: u64,
    pub ul_kbps: u64,
    pub cipher: String,
}

pub enum WorkerMsg {
    Log(String, LogLevel),
    Progress { tried: usize, pct: f32 },
    Found(WorkingResult),
    Finished { stopped: bool },
}

#[derive(Clone)]
pub struct ReleaseInfo {
    pub tag: String,
    pub html_url: String,
    pub asset_name: Option<String>,
    pub download_url: Option<String>,
}

pub enum AppUpdateState {
    Idle,
    Checking,
    UpToDate(String),
    Available(ReleaseInfo),
    Updating { stage: String, progress: f32 },
    Error(String),
}

pub enum AppUpdateMsg {
    CheckResult(Result<ReleaseInfo, String>),
    Progress { stage: String, progress: f32 },
    ReadyToRestart(PathBuf),
    Failed(String),
}

pub enum XrayUpdateState {
    Idle,
    Checking,
    UpToDate(String),
    Available(ReleaseInfo),
    Installing { stage: String, progress: f32 },
    Installed(String),
    Error(String),
}

pub enum XrayMsg {
    VersionDetected(Option<String>),
    CheckResult(Result<ReleaseInfo, String>),
    Progress { stage: String, progress: f32 },
    InstallDone { path: PathBuf, tag: String },
    InstallFailed(String),
}

#[derive(Clone)]
pub struct ScanParams {
    pub xray_path: PathBuf,
    pub output_path: PathBuf,
    pub base_cfg: Value,
    pub summary: String,
    pub target_found: usize,
    pub max_attempts: usize,
    pub timeout_secs: u64,
    pub run_ref: bool,
    pub strategy: Strategy,
    pub override_fm: bool,
    pub fm_obj: Option<Value>,
    pub ping_url: String,
    pub dl_url: String,
    pub ul_url: String,
}

/// RAII guard that guarantees temporary files are cleaned up on drop.
pub struct TempGuard(pub PathBuf);

impl Drop for TempGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}