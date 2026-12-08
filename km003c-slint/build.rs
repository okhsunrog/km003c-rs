//! Compiles the UI, and tells the About tile what it was built from: the
//! commit, its date and the Slint revision.

use std::path::Path;
use std::process::Command;

fn main() {
    slint_build::compile(".").unwrap();

    let commit = git(&["rev-parse", "--short=7", "HEAD"]).unwrap_or_else(|| "unknown".into());
    println!("cargo:rustc-env=KM003C_COMMIT={commit}");
    // The commit's date rather than the build's: the same for every build
    // of a commit. Without git, the day of the build.
    let date = git(&["log", "-1", "--format=%cs"]).unwrap_or_else(build_date);
    println!("cargo:rustc-env=KM003C_BUILD_DATE={date}");
    println!(
        "cargo:rustc-env=KM003C_SLINT_REV={}",
        slint_revision().unwrap_or_else(|| "unknown".into())
    );

    // Run again when HEAD moves: on a branch, its ref file changes on commit.
    if let Some(git_dir) = git(&["rev-parse", "--git-dir"]) {
        let git_dir = Path::new(&git_dir);
        println!("cargo:rerun-if-changed={}", git_dir.join("HEAD").display());
        if let Some(head) = std::fs::read_to_string(git_dir.join("HEAD")).ok()
            && let Some(reference) = head.trim().strip_prefix("ref: ")
        {
            println!("cargo:rerun-if-changed={}", git_dir.join(reference).display());
        }
    }
    println!("cargo:rerun-if-changed=../Cargo.lock");
}

fn git(args: &[&str]) -> Option<String> {
    let output = Command::new("git").args(args).output().ok()?;
    output
        .status
        .success()
        .then(|| String::from_utf8_lossy(&output.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// The day of the build, as YYYY-MM-DD.
fn build_date() -> String {
    let seconds = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    // Days to a civil date (Howard Hinnant's algorithm).
    let days = seconds.div_euclid(86_400) + 719_468;
    let era = days.div_euclid(146_097);
    let day_of_era = days - era * 146_097;
    let year_of_era = (day_of_era - day_of_era / 1460 + day_of_era / 36_524 - day_of_era / 146_096) / 365;
    let day_of_year = day_of_era - (365 * year_of_era + year_of_era / 4 - year_of_era / 100);
    let month_index = (5 * day_of_year + 2) / 153;
    let day = day_of_year - (153 * month_index + 2) / 5 + 1;
    let month = if month_index < 10 {
        month_index + 3
    } else {
        month_index - 9
    };
    let year = year_of_era + era * 400 + i64::from(month <= 2);
    format!("{year:04}-{month:02}-{day:02}")
}

/// The Slint revision the workspace pins, from the lock file.
fn slint_revision() -> Option<String> {
    let lock = std::fs::read_to_string("../Cargo.lock").ok()?;
    let block = lock
        .split("[[package]]")
        .find(|block| block.contains("\nname = \"slint\"\n"))?;
    let version = block
        .lines()
        .find_map(|line| line.strip_prefix("version = \""))?
        .trim_end_matches('"');
    let source = block.lines().find_map(|line| line.strip_prefix("source = \""))?;
    let revision = source.rsplit('#').next()?.trim_end_matches('"');
    Some(format!("{version} ({})", &revision[..revision.len().min(10)]))
}
