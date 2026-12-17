use cfg_aliases::cfg_aliases;

#[cfg(target_os = "windows")]
struct WindowsBuild {}

#[cfg(target_os = "windows")]
impl WindowsBuild {
    pub fn check_for_win() {
        // add third_party dir to link search path
        let target = std::env::var("TARGET").unwrap_or_default();
        let variant = if target.contains("x86_64") {
            "x86_64"
        } else if target.contains("i686") {
            "i686"
        } else if target.contains("aarch64") {
            "arm64"
        } else {
            return;
        };

        let mut path = std::path::PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
        path.push("third_party");
        path.push(variant);
        println!("cargo:rustc-link-search=native={}", path.to_str().unwrap());
    }
}

fn workdir() -> Option<String> {
    if let Ok(cargo_manifest_dir) = std::env::var("CARGO_MANIFEST_DIR") {
        return Some(cargo_manifest_dir);
    }

    let dest = std::env::var("OUT_DIR");
    if dest.is_err() {
        return None;
    }
    let dest = dest.unwrap();

    let seperator = regex::Regex::new(r"(/target/(.+?)/build/)|(\\target\\(.+?)\\build\\)")
        .expect("Invalid regex");
    let parts = seperator.split(dest.as_str()).collect::<Vec<_>>();

    if parts.len() >= 2 {
        return Some(parts[0].to_string());
    }

    None
}

fn check_locale() {
    let workdir = workdir().unwrap_or("./".to_string());

    let locale_path = format!("{workdir}/**/locales/**/*");
    if let Ok(globs) = globwalk::glob(locale_path) {
        for entry in globs {
            if let Err(e) = entry {
                println!("cargo:i18n-error={e}");
                continue;
            }

            let entry = entry.unwrap().into_path();
            println!("cargo:rerun-if-changed={}", entry.display());
        }
    }
}

fn git_output(args: &[&str]) -> Option<String> {
    let output = std::process::Command::new("git").args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    Some(String::from_utf8(output.stdout).ok()?.trim().to_string())
}

/// Product version from `talen/Cargo.toml`, two levels above this crate
/// (`talen/kernel/native`). The kernel crate versions independently (2.7.x,
/// following upstream), so `CARGO_PKG_VERSION` here is not the product version.
fn read_product_version() -> Option<String> {
    let manifest = std::path::Path::new(&std::env::var("CARGO_MANIFEST_DIR").ok()?)
        .parent()?
        .parent()?
        .join("Cargo.toml");
    println!("cargo:rerun-if-changed={}", manifest.display());

    let text = std::fs::read_to_string(manifest).ok()?;
    let mut in_package = false;
    for line in text.lines() {
        let line = line.trim();
        if line.starts_with('[') {
            in_package = line == "[package]";
            continue;
        }
        if in_package
            && let Some((key, value)) = line.split_once('=')
            && key.trim() == "version"
        {
            return Some(value.trim().trim_matches('"').to_owned());
        }
    }
    None
}

/// Build identity reported by the kernel CLI's `--version`, peer info and panic
/// reports; the product binaries print `talen/Cargo.toml`'s version directly.
///
/// `<product version>` when HEAD is exactly at tag `v<product version>` and the
/// tree is clean; otherwise `<product version>+g<short hash>[.dirty]`. Without
/// git it degrades to `<product version>`; an unreadable product manifest falls
/// back to this crate's `CARGO_PKG_VERSION`.
fn version_string() -> String {
    let Some(version) = read_product_version() else {
        return std::env::var("CARGO_PKG_VERSION").unwrap_or_default();
    };

    let dirty = git_output(&["status", "--porcelain", "--untracked-files=no"])
        .is_some_and(|out| !out.is_empty());
    let at_release_tag = git_output(&["describe", "--tags", "--exact-match", "HEAD"])
        .is_some_and(|tag| tag == format!("v{version}"));
    if at_release_tag && !dirty {
        return version;
    }

    let Some(hash) = git_output(&["rev-parse", "--short=8", "HEAD"]) else {
        return if dirty {
            format!("{version}+dirty")
        } else {
            version
        };
    };
    if dirty {
        format!("{version}+g{hash}.dirty")
    } else {
        format!("{version}+g{hash}")
    }
}

fn set_build_version() {
    println!("cargo:rustc-env=TALEN_VERSION={}", version_string());

    // Refresh the version even when a new commit does not change package sources.
    let args = [
        "rev-parse",
        "--git-path",
        "HEAD",
        "--git-path",
        "refs",
        "--git-path",
        "packed-refs",
    ];
    if let Some(paths) = git_output(&args) {
        for path in paths.lines() {
            if std::path::Path::new(path).exists() {
                println!("cargo:rerun-if-changed={path}");
            }
        }
    }
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    cfg_aliases! {
        mobile: {
            any(
                target_os = "android",
                target_os = "ios",
                all(target_os = "macos", feature = "macos-ne"),
                target_env = "ohos"
            )
        }
    }

    #[cfg(target_os = "windows")]
    WindowsBuild::check_for_win();

    check_locale();
    set_build_version();
    Ok(())
}
