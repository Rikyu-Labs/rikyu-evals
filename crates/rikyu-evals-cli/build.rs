// WHY: release qualification must identify the source compiled into this binary.
use std::{
    io::Write,
    os::unix::ffi::OsStrExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
};

fn git_command(root: &Path) -> Command {
    let mut command = Command::new("git");
    command.arg("--no-optional-locks").arg("-C").arg(root);
    command
}

fn git_bytes(root: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let output = git_command(root).args(args).output().ok()?;
    output.status.success().then_some(output.stdout)
}

fn git(root: &Path, args: &[&str]) -> Option<String> {
    String::from_utf8(git_bytes(root, args)?)
        .ok()
        .map(|s| s.trim().to_owned())
}

fn git_input(root: &Path, args: &[&str], bytes: &[u8]) -> Option<Vec<u8>> {
    // No -w: neither objects nor the index are written by the build.
    let mut child = git_command(root)
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .ok()?;
    let mut stdin = child.stdin.take()?;
    // Drain stdout while writing: a large batch can fill both pipes.
    let output = std::thread::scope(|scope| {
        let writer = scope.spawn(move || stdin.write_all(bytes));
        let output = child.wait_with_output().ok()?;
        writer.join().ok()?.ok()?;
        Some(output)
    })?;
    output.status.success().then_some(output.stdout)
}

fn source_revision(root: &Path, sha: String) -> Option<String> {
    if git_bytes(
        root,
        &["status", "--porcelain=v1", "-z", "--untracked-files=all"],
    )?
    .is_empty()
    {
        return Some(sha);
    }
    let files = git_bytes(
        root,
        &[
            "ls-files",
            "-z",
            "--cached",
            "--others",
            "--exclude-standard",
        ],
    )?;
    let mut paths: Vec<_> = files.split(|b| *b == 0).filter(|p| !p.is_empty()).collect();
    paths.sort_unstable();
    paths.dedup();
    let mut present = Vec::with_capacity(paths.len());
    let mut input = Vec::new();
    for path in &paths {
        let file = root.join(std::ffi::OsStr::from_bytes(path));
        let exists = match std::fs::symlink_metadata(file) {
            Ok(_) => true,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => false,
            Err(_) => return None,
        };
        present.push(exists);
        if exists {
            // --stdin-paths accepts C-quoted lines, preserving newlines, quotes,
            // backslashes and non-UTF-8 bytes without consulting core.quotePath.
            input.push(b'"');
            for byte in *path {
                match byte {
                    b'"' | b'\\' => input.extend_from_slice(&[b'\\', *byte]),
                    b' '..=b'~' => input.push(*byte),
                    _ => input.extend_from_slice(format!("\\{byte:03o}").as_bytes()),
                }
            }
            input.extend_from_slice(b"\"\n");
        }
    }
    let blobs = git_input(
        root,
        &["hash-object", "--no-filters", "--stdin-paths"],
        &input,
    )?;
    let mut blobs = blobs.split(|b| *b == b'\n').filter(|id| !id.is_empty());
    let mut listing = Vec::new();
    for (path, exists) in paths.iter().zip(present) {
        let blob = if exists {
            let id = blobs.next()?;
            if id.len() != sha.len() || !id.iter().all(u8::is_ascii_hexdigit) {
                return None;
            }
            id
        } else {
            b"DELETED"
        };
        listing.extend_from_slice(path);
        listing.push(0);
        listing.extend_from_slice(blob);
        listing.push(b'\n');
    }
    if blobs.next().is_some() {
        return None;
    }
    let id = String::from_utf8(git_input(root, &["hash-object", "--stdin"], &listing)?).ok()?;
    Some(format!("{sha}-dirty-{}", id.trim()))
}

fn watch(path: &Path) {
    if path.exists() {
        println!("cargo:rerun-if-changed={}", path.display());
    }
}

fn main() {
    let root = std::env::current_dir()
        .ok()
        .and_then(|cwd| git(&cwd, &["rev-parse", "--show-toplevel"]))
        .map(PathBuf::from);
    let revision = root
        .and_then(|root| {
            // --git-path handles linked worktrees as well as ordinary repositories.
            for name in ["HEAD", "index", "packed-refs", "refs/heads"]
                .into_iter()
                .map(str::to_owned)
                .chain(git(&root, &["symbolic-ref", "-q", "HEAD"]))
            {
                if let Some(path) = git(&root, &["rev-parse", "--git-path", &name]) {
                    watch(&root.join(path));
                }
            }
            for path in ["crates", "fixtures", "Cargo.toml", "Cargo.lock"] {
                watch(&root.join(path));
            }
            git(&root, &["rev-parse", "HEAD"])
                .filter(|s| s.len() == 40 || s.len() == 64)
                .filter(|s| s.bytes().all(|b| b.is_ascii_hexdigit()))
                // Fail closed if any part of the source identity cannot be read or hashed.
                .and_then(|sha| source_revision(&root, sha))
        })
        .unwrap_or_else(|| "unidentified".into());
    println!("cargo:rustc-env=RIKYU_BUILD_REVISION={revision}");
}
