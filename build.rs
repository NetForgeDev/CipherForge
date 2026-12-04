fn main() {
    println!("cargo:rerun-if-changed=assets/icon.ico");
    if std::env::var_os("CARGO_CFG_WINDOWS").is_some() {
        let mut res = winresource::WindowsResource::new();
        res.set_icon("assets/icon.ico");
        res.set("ProductName", "CipherForge");
        res.set(
            "FileDescription",
            "TLS Cipher Suite Scanner & Evolutionary Optimizer for the F&F Method",
        );
        res.set("CompanyName", "NetForgeDev");
        res.set("LegalCopyright", "Copyright (c) 2026 NetForgeDev (GNU GPL v3.0)");
        res.set("OriginalFilename", "CipherForge.exe");
        res.set("InternalName", "CipherForge");
        res.compile().expect("Failed to compile Windows icon resource");
    }
}