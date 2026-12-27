use assert_cmd::cargo::cargo_bin_cmd;
use indoc::{formatdoc, indoc};

const PAK: &str = "../vrepak/tests/packs/pack_v11.pak";

#[test]
fn test_cli_info() {
    let assert = cargo_bin_cmd!("vrepak").arg("info").arg(PAK).assert();
    assert.success().stdout(indoc! {"
        mount point: ../mount/point/root/
        version: V11
        version major: Fnv64BugFix
        encrypted index: false
        encrytion guid: Some(00000000000000000000000000000000)
        compression: None
        path hash seed: Some(205C5A7D)
        4 file entries
    "});
}

#[test]
fn test_cli_list() {
    let assert = cargo_bin_cmd!("vrepak")
        .arg("list")
        .arg("-s")
        .arg("")
        .arg(PAK)
        .assert();
    assert.success().stdout(indoc! {r#"
        ../mount/point/root/directory/nested.txt
        ../mount/point/root/test.png
        ../mount/point/root/test.txt
        ../mount/point/root/zeros.bin
    "#});

    let assert = cargo_bin_cmd!("vrepak")
        .arg("list")
        .arg("-s")
        .arg("../mount")
        .arg(PAK)
        .assert();
    assert.success().stdout(indoc! {r#"
        point/root/directory/nested.txt
        point/root/test.png
        point/root/test.txt
        point/root/zeros.bin
    "#});

    let assert = cargo_bin_cmd!("vrepak")
        .arg("list")
        .arg("-s")
        .arg("../mount/root/asdf")
        .arg(PAK)
        .assert();
    assert.failure().stderr(indoc! {r#"
        Error: Prefix "../mount/root/asdf" does not match path "../mount/point/root/directory/nested.txt"
    "#});
}

#[test]
fn test_cli_get() {
    let assert = cargo_bin_cmd!("vrepak")
        .arg("get")
        .arg("-s")
        .arg("../mount/point")
        .arg(PAK)
        .arg("root/test.txt")
        .assert();
    assert.success().stdout(indoc! {r#"
        Lorem ipsum dolor sit amet, consectetur adipiscing elit, sed do eiusmod tempor incididunt ut labore et dolore magna aliqua. Ut enim ad minim veniam, quis nostrud exercitation ullamco laboris nisi ut aliquip ex ea commodo consequat. Duis aute irure dolor in reprehenderit in voluptate velit esse cillum dolore eu fugiat nulla pariatur. Excepteur sint occaecat cupidatat non proident, sunt in culpa qui officia deserunt mollit anim id est laborum.
    "#});

    let assert = cargo_bin_cmd!("vrepak")
        .arg("get")
        .arg("-s")
        .arg("../mount/point")
        .arg(PAK)
        .arg("root/doesnotexist.txt")
        .assert();
    assert.failure().stderr(indoc! {r#"
        Error: No entry found at doesnotexist.txt
    "#});
}

#[test]
fn test_cli_pack() {
    let dir = tempfile::tempdir().unwrap();

    let out_pak = dir.path().join("output.pak");
    let out_dir = dir.path().join("output");

    let assert = cargo_bin_cmd!("vrepak")
        .arg("pack")
        .arg("../vrepak/tests/pack/")
        .arg("-m")
        .arg("../mount/point/root")
        .arg("--version")
        .arg("V11")
        .arg(&out_pak)
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Packed 4 files to {}
    "#, out_pak.to_string_lossy()});

    // TODO test packing to non-empty file

    let assert = cargo_bin_cmd!("vrepak")
        .arg("unpack")
        .arg(&out_pak)
        .arg("-s")
        .arg("../mount/point/root")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 4 files to {} from {}
    "#, out_dir.to_string_lossy(), out_pak.to_string_lossy()});
    // unpack writes a manifest sidecar: it must parse and list all files
    let manifest_text = std::fs::read_to_string(out_dir.join("vrepak-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest["files"].as_array().unwrap().len(), 4);
    std::fs::remove_file(out_dir.join("vrepak-manifest.json")).unwrap();
    assert!(!dir_diff::is_different("../vrepak/tests/pack/", out_dir).unwrap());
}

#[test]
fn test_cli_unpack() {
    let dir = tempfile::tempdir().unwrap();

    let assert = cargo_bin_cmd!("vrepak")
        .arg("unpack")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("-o")
        .arg(dir.path())
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 4 files to {} from ../vrepak/tests/packs/pack_v11.pak
    "#, &dir.path().to_string_lossy()});
    // unpack writes a manifest sidecar next to the files
    let manifest_text = std::fs::read_to_string(dir.path().join("vrepak-manifest.json")).unwrap();
    let manifest: serde_json::Value = serde_json::from_str(&manifest_text).unwrap();
    assert_eq!(manifest["files"].as_array().unwrap().len(), 4);
    assert!(!dir_diff::is_different("../vrepak/tests/pack/", dir.path().join("point")).unwrap());

    // TODO test unpacking to non-empty directory
}

#[test]
fn test_cli_unpack_include() {
    let dir = tempfile::tempdir().unwrap();

    let assert = cargo_bin_cmd!("vrepak")
        .arg("unpack")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("-i")
        .arg("point/**/*.txt")
        .arg("-o")
        .arg(dir.path())
        .assert();
    assert.success().stdout(formatdoc! {r#"
        Unpacked 2 files to {} from ../vrepak/tests/packs/pack_v11.pak
    "#, &dir.path().to_string_lossy()});
}

#[test]
fn test_cli_diff_identical() {
    let assert = cargo_bin_cmd!("vrepak")
        .arg("diff")
        .arg(PAK)
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        --- ../vrepak/tests/packs/pack_v11.pak (V11, 4 files)
        +++ ../vrepak/tests/packs/pack_v11.pak (V11, 4 files)
        Only in ../vrepak/tests/packs/pack_v11.pak (0):
        Only in ../vrepak/tests/packs/pack_v11.pak (0):
        Differing (0):
        Identical files: 4
    "#});

    // same, but skipping content hashing
    let assert = cargo_bin_cmd!("vrepak")
        .arg("diff")
        .arg(PAK)
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("--names-only")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        --- ../vrepak/tests/packs/pack_v11.pak (V11, 4 files)
        +++ ../vrepak/tests/packs/pack_v11.pak (V11, 4 files)
        Only in ../vrepak/tests/packs/pack_v11.pak (0):
        Only in ../vrepak/tests/packs/pack_v11.pak (0):
        Differing (0):
        Identical files: 4
    "#});
}

#[test]
fn test_cli_diff_different() {
    let dir = tempfile::tempdir().unwrap();
    let unpacked = dir.path().join("unpacked");
    let extra_pak = dir.path().join("extra.pak");

    // unpack, add one file, repack
    cargo_bin_cmd!("vrepak")
        .arg("unpack")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .arg("-o")
        .arg(&unpacked)
        .assert()
        .success();
    std::fs::write(unpacked.join("point/root/extra.txt"), "extra").unwrap();
    cargo_bin_cmd!("vrepak")
        .arg("pack")
        .arg(&unpacked)
        .arg("-m")
        .arg("../mount")
        .arg("--version")
        .arg("V11")
        .arg(&extra_pak)
        .assert()
        .success();

    let assert = cargo_bin_cmd!("vrepak")
        .arg("diff")
        .arg(PAK)
        .arg(&extra_pak)
        .arg("-s")
        .arg("../mount")
        .assert();
    assert.failure().stdout(formatdoc! {r#"
        --- ../vrepak/tests/packs/pack_v11.pak (V11, 4 files)
        +++ {} (V11, 5 files)
        Only in ../vrepak/tests/packs/pack_v11.pak (0):
        Only in {} (1):
          point/root/extra.txt
        Differing (0):
        Identical files: 4
    "#, extra_pak.to_string_lossy(), extra_pak.to_string_lossy()});
}

#[test]
fn test_cli_hashlist() {
    let assert = cargo_bin_cmd!("vrepak")
        .arg("hash-list")
        .arg(PAK)
        .arg("-s")
        .arg("../mount")
        .assert();
    assert.success().stdout(formatdoc! {r#"
        246c88de650fb20d63abaeb7c1bd8556d0ea260bf4579beafe0b2597e00270a5 point/root/directory/nested.txt
        d7d3e1c21a5b98621add61a4244a413abf5ad6413b0d25ba09bfd5536c75e3b1 point/root/test.png
        56293a80e0394d252e995f2debccea8223e4b5b2b150bee212729b3b39ac4d46 point/root/test.txt
        e5a00aa9991ac8a5ee3109844d84a55583bd20572ad3ffcd42792f3c36b183ad point/root/zeros.bin
    "#});
}

#[test]
fn unpack_subset_and_repack_encrypted_metadata() {
    let dir = tempfile::tempdir().unwrap();
    let input = dir.path().join("files");
    let output = dir.path().join("result.pak");
    let key = "42".repeat(32);
    let archive = dir.path().join("source.pak");
    cargo_bin_cmd!("vrepak")
        .args([
            "-a",
            &key,
            "pack",
            "../vrepak/tests/pack",
            "-m",
            "../../../nested/",
            "--compression",
            "Zlib",
            "--encrypt-index=false",
        ])
        .arg(&archive)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .args([
            "-a",
            &key,
            "unpack",
            "--store-keys",
            "-i",
            "nested/**/*.txt",
            "-o",
        ])
        .arg(&input)
        .arg(&archive)
        .assert()
        .success();
    let manifest = vrepak::PakManifest::load_if_present(&input)
        .unwrap()
        .unwrap();
    assert_eq!(manifest.files.len(), 2);
    assert!(manifest.find("nested/root/test.txt").unwrap().encrypted);
    cargo_bin_cmd!("vrepak")
        .arg("pack")
        .arg(&input)
        .arg(&output)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .arg("hash-list")
        .arg(&output)
        .assert()
        .failure();
    cargo_bin_cmd!("vrepak")
        .args(["-a", &key, "hash-list"])
        .arg(&output)
        .assert()
        .success();
    let mut stream = std::fs::File::open(output).unwrap();
    let pak = vrepak::PakBuilder::new().reader(&mut stream).unwrap();
    assert_eq!(pak.used_compression(), vec![vrepak::Compression::Zlib]);
}

#[test]
fn index_only_key_roundtrip_and_no_implicit_export() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("input");
    std::fs::create_dir(&src).unwrap();
    let key = "24".repeat(32);
    let pak = dir.path().join("first.pak");
    let out = dir.path().join("out");
    let repack = dir.path().join("repack.pak");
    cargo_bin_cmd!("vrepak")
        .args(["-a", &key, "pack"])
        .arg(&src)
        .arg(&pak)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .args(["-a", &key, "unpack", "-o"])
        .arg(&out)
        .arg(&pak)
        .assert()
        .success();
    assert!(
        vrepak::PakManifest::load_if_present(&out)
            .unwrap()
            .unwrap()
            .index_key
            .is_none()
    );
    cargo_bin_cmd!("vrepak")
        .args(["-a", &key, "unpack", "--store-keys", "-o"])
        .arg(&out)
        .arg(&pak)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .arg("pack")
        .arg(&out)
        .arg(&repack)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .args(["-a", &key, "info"])
        .arg(&repack)
        .assert()
        .success();
    cargo_bin_cmd!("vrepak")
        .arg("info")
        .arg(&repack)
        .assert()
        .failure();
}

#[test]
fn failed_pack_keeps_original_and_invalid_manifest_is_an_error() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    let out = dir.path().join("old.pak");
    std::fs::write(&out, b"original").unwrap();
    std::fs::write(src.join("a"), b"test").unwrap();
    cargo_bin_cmd!("vrepak")
        .args(["pack", "--version", "V5", "--compression", "Zstd"])
        .arg(&src)
        .arg(&out)
        .assert()
        .failure();
    assert_eq!(std::fs::read(&out).unwrap(), b"original");
    std::fs::write(src.join(vrepak::MANIFEST_FILENAME), b"{").unwrap();
    cargo_bin_cmd!("vrepak")
        .arg("pack")
        .arg(&src)
        .arg(&out)
        .assert()
        .failure();
    assert_eq!(std::fs::read(&out).unwrap(), b"original");
}

#[test]
fn wuwa_manifest_restores_archive_layout() {
    use aes::cipher::KeyInit;
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let src = root.join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(src.join("one"), vec![17; 1134]).unwrap();
    std::fs::write(src.join("two"), vec![42; 65537]).unwrap();
    let key = "42".repeat(32);
    let cmd = || {
        let mut c = cargo_bin_cmd!("vrepak");
        c.current_dir(root).args(["-a", &key]);
        c
    };
    let mount = "../../../Demo/Content/";
    cmd()
        .args([
            "--engine",
            "wuthering-waves",
            "pack",
            "src",
            "original.pak",
            "-m",
            mount,
            "--compression",
            "Zlib",
            "--path-hash-seed",
            "987654321",
        ])
        .assert()
        .success();
    let original = std::fs::read(root.join("original.pak")).unwrap();
    for (prefix, folder) in [("../../../", "nested"), (mount, "flat")] {
        cmd()
            .args([
                "--engine",
                "wuthering-waves",
                "unpack",
                "original.pak",
                "-s",
                prefix,
                "-o",
                folder,
            ])
            .assert()
            .success();
        cmd()
            .args(["pack", folder, "roundtrip.pak"])
            .assert()
            .success();
        assert_eq!(std::fs::read(root.join("roundtrip.pak")).unwrap(), original);
    }

    cmd()
        .args([
            "pack",
            "nested",
            "override.pak",
            "-m",
            "../../../",
            "--path-hash-seed",
            "0",
        ])
        .assert()
        .success();
    let mut file = std::fs::File::open(root.join("override.pak")).unwrap();
    let pak = vrepak::PakBuilder::new()
        .engine(vrepak::Engine::WutheringWaves)
        .key(aes::Aes256::new_from_slice(&[0x42; 32]).unwrap())
        .reader(&mut file)
        .unwrap();
    assert_eq!(pak.mount_point(), "../../../");
    assert_eq!(pak.path_hash_seed(), Some(0));
    assert!(pak.entry_info("Demo/Content/one").is_some());
}

#[test]
fn wuwa_reuse_checks_edits_and_protects_the_source() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("src")).unwrap();
    std::fs::write(root.join("src/a"), b"before").unwrap();
    std::fs::write(root.join("src/b"), vec![7; 150000]).unwrap();
    let cmd = || {
        let mut c = cargo_bin_cmd!("vrepak");
        c.current_dir(root)
            .args(["--engine", "wuthering-waves", "-a", &"42".repeat(32)]);
        c
    };
    cmd()
        .args(["pack", "src", "base.pak", "--compression", "Zlib"])
        .assert()
        .success();
    cmd().args(["unpack", "base.pak"]).assert().success();
    let original = std::fs::read(root.join("base.pak")).unwrap();
    cmd()
        .args(["pack", "base", "base.pak", "--reuse-from", "base.pak"])
        .assert()
        .failure();
    assert_eq!(std::fs::read(root.join("base.pak")).unwrap(), original);
    let repack = || {
        cmd()
            .args(["pack", "base", "out.pak", "--reuse-from", "base.pak"])
            .assert()
            .success();
    };
    repack();
    assert_eq!(std::fs::read(root.join("out.pak")).unwrap(), original);
    std::fs::write(root.join("base/a"), b"edited").unwrap();
    repack();
    cmd().args(["unpack", "out.pak"]).assert().success();
    assert_eq!(std::fs::read(root.join("out/a")).unwrap(), b"edited");
    assert_eq!(std::fs::read(root.join("out/b")).unwrap(), vec![7; 150000]);
}

#[test]
fn wuwa_defaults_and_force() {
    let dir = tempfile::tempdir().unwrap();
    let src = dir.path().join("src");
    std::fs::create_dir(&src).unwrap();
    let data = vec![17; 300000];
    std::fs::write(src.join("file"), &data).unwrap();
    let pak = dir.path().join("test.pak");
    let key = "42".repeat(32);
    let cmd = || {
        let mut c = cargo_bin_cmd!("vrepak");
        c.args(["-a", &key, "--engine", "wuthering-waves"]);
        c
    };
    cmd()
        .args(["pack", "--compression", "Zlib"])
        .arg(&src)
        .arg(&pak)
        .assert()
        .success();
    cmd().arg("unpack").arg(&pak).assert().success();
    let file = dir.path().join("test/file");
    assert_eq!(std::fs::read(&file).unwrap(), data);
    std::fs::write(&file, b"old").unwrap();
    cmd()
        .args(["unpack", "-o"])
        .arg(dir.path().join("test"))
        .arg(&pak)
        .assert()
        .failure();
    assert_eq!(std::fs::read(&file).unwrap(), b"old");
    cmd()
        .args(["unpack", "--force"])
        .arg(&pak)
        .assert()
        .success();
    assert_eq!(std::fs::read(file).unwrap(), data);
    cmd()
        .args(["pack", "--version", "V8B"])
        .arg(&src)
        .arg(&pak)
        .assert()
        .failure();
}
