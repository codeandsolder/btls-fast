#[cfg(feature = "source-build")]
use std::ffi::OsString;
use std::fs;
use std::io;
#[cfg(feature = "source-build")]
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
#[cfg(feature = "source-build")]
use std::process::{Command, Output};

use crate::config::Config;
#[cfg(feature = "source-build")]
use crate::prefix::PrefixCallback;
#[cfg(feature = "source-build")]
use crate::prefix::{PREFIX, audit_prefixed_symbols, regenerate_prefix_symbols};

#[cfg(feature = "source-build")]
mod cache;
mod config;
#[cfg(feature = "source-build")]
mod copy_tree;
mod cxx_runtime;
mod native_input;
mod package;
#[cfg(feature = "source-build")]
mod patches;
#[cfg(feature = "source-build")]
mod prefix;

use native_input::find_archives;

#[cfg(feature = "source-build")]
fn should_use_cmake_cross_compilation(config: &Config) -> bool {
    if config.host == config.target {
        return false;
    }
    match config.target_os.as_str() {
        "macos" | "ios" | "tvos" => {
            // Cross-compiling for Apple platforms on macOS is supported using the normal Xcode
            // tools, along with the settings from `cmake_params_apple`.
            !config.host.ends_with("-darwin")
        }
        _ => true,
    }
}

// Android NDK >= 19.
#[cfg(feature = "source-build")]
const CMAKE_PARAMS_ANDROID_NDK: &[(&str, &[(&str, &str)])] = &[
    ("aarch64", &[("ANDROID_ABI", "arm64-v8a")]),
    ("arm", &[("ANDROID_ABI", "armeabi-v7a")]),
    ("x86", &[("ANDROID_ABI", "x86")]),
    ("x86_64", &[("ANDROID_ABI", "x86_64")]),
];

#[cfg(feature = "source-build")]
fn cmake_params_android(config: &Config) -> &'static [(&'static str, &'static str)] {
    for (android_arch, params) in CMAKE_PARAMS_ANDROID_NDK {
        if *android_arch == config.target_arch {
            return params;
        }
    }
    &[]
}

#[cfg(feature = "source-build")]
const CMAKE_PARAMS_APPLE: &[(&str, &[(&str, &str)])] = &[
    // iOS
    (
        "aarch64-apple-ios",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "iphoneos"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "aarch64-apple-ios-sim",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "iphonesimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "x86_64-apple-ios",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "x86_64"),
            ("CMAKE_OSX_SYSROOT", "iphonesimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    // tvOS
    (
        "aarch64-apple-tvos",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "appletvos"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "aarch64-apple-tvos-sim",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "appletvsimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    (
        "x86_64-apple-tvos",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "x86_64"),
            ("CMAKE_OSX_SYSROOT", "appletvsimulator"),
            ("CMAKE_MACOSX_BUNDLE", "OFF"),
        ],
    ),
    // macOS
    (
        "aarch64-apple-darwin",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "arm64"),
            ("CMAKE_OSX_SYSROOT", "macosx"),
        ],
    ),
    (
        "x86_64-apple-darwin",
        &[
            ("CMAKE_OSX_ARCHITECTURES", "x86_64"),
            ("CMAKE_OSX_SYSROOT", "macosx"),
        ],
    ),
];

#[cfg(feature = "source-build")]
fn cmake_params_apple(config: &Config) -> &'static [(&'static str, &'static str)] {
    for (next_target, params) in CMAKE_PARAMS_APPLE {
        if *next_target == config.target {
            return params;
        }
    }
    &[]
}

#[cfg(feature = "source-build")]
fn get_apple_sdk_name(config: &Config) -> io::Result<&'static str> {
    cmake_params_apple(config)
        .iter()
        .find_map(|(name, value)| (*name == "CMAKE_OSX_SYSROOT").then_some(*value))
        .ok_or_else(|| io::Error::other(format!("cannot find SDK for {}", config.target)))
}

/// Prepare the native source once, before patching or configuring it.
#[cfg(feature = "source-build")]
fn prepare_source(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    if let Some(path) = &config.env.source_path {
        if !path.is_dir() {
            return Err(format!("BoringSSL source path does not exist: {}", path.display()).into());
        }
        return Ok(());
    }

    let submodule = config.manifest_dir.join("deps/boringssl");
    if !submodule.join("CMakeLists.txt").exists() {
        return Err("missing vendored BoringSSL; run git submodule update --init --recursive before building".into());
    }

    if config.source_dir.exists() {
        fs::remove_dir_all(&config.source_dir)?;
    }
    copy_tree::copy_tree(&submodule, &config.source_dir).inspect_err(|_| {
        let _ = fs::remove_dir_all(&config.source_dir);
    })?;

    // Git metadata must not keep the copied source tied to the original checkout.
    let git = config.source_dir.join(".git");
    if git.is_dir() {
        fs::remove_dir_all(git)?;
    } else if git.exists() {
        fs::remove_file(git)?;
    }
    Ok(())
}

/// Returns the platform-specific output path for lib.
///
/// MSVC generator on Windows place static libs in a target sub-folder,
/// so adjust library location based on platform and build target.
/// See issue: <https://github.com/alexcrichton/cmake-rs/issues/18>
#[cfg(feature = "source-build")]
fn msvc_lib_subdir(config: &Config) -> io::Result<Option<&'static str>> {
    if !config.target.ends_with("-msvc") {
        return Ok(None);
    }
    // Match cmake-rs's profile selection.
    let debug = match config
        .env
        .debug
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some("false") => false,
        Some("true") => true,
        other => {
            return Err(io::Error::other(format!(
                "invalid or missing DEBUG: {other:?}"
            )));
        }
    };
    let subdir = match config
        .env
        .opt_level
        .as_deref()
        .and_then(std::ffi::OsStr::to_str)
    {
        Some("0") => "Debug",
        Some("1" | "2" | "3") => {
            if debug {
                "RelWithDebInfo"
            } else {
                "Release"
            }
        }
        Some("s" | "z") => "MinSizeRel",
        other => {
            return Err(io::Error::other(format!(
                "invalid or missing OPT_LEVEL: {other:?}"
            )));
        }
    };
    Ok(Some(subdir))
}

/// Returns a new `cmake::Config` for building `BoringSSL`.
///
/// It will add platform-specific parameters if needed.
#[cfg(feature = "source-build")]
fn get_boringssl_cmake_config(config: &Config) -> io::Result<cmake::Config> {
    let src_path = &config.source_dir;
    let mut boringssl_cmake = cmake::Config::new(src_path);

    // Cargo builds only libssl and libcrypto, not BoringSSL's test suite.
    boringssl_cmake.define("BUILD_TESTING", "OFF");

    if config.features.prefix_symbols {
        boringssl_cmake.define("BORINGSSL_PREFIX", PREFIX.as_str());
    }

    // Explicit overrides must apply to native builds too, otherwise bindgen
    // and CMake can use different sysroots.
    if let Some(sysroot) = &config.env.sysroot {
        boringssl_cmake.define("CMAKE_SYSROOT", sysroot);
    }

    if let Some(toolchain) = &config.env.compiler_external_toolchain {
        boringssl_cmake
            .define("CMAKE_C_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_CXX_COMPILER_EXTERNAL_TOOLCHAIN", toolchain)
            .define("CMAKE_ASM_COMPILER_EXTERNAL_TOOLCHAIN", toolchain);
    }

    if config.target_env == "msvc" {
        // Explicitly use the non-debug CRT.
        // This is required now because newest BoringSSL requires CMake 3.22 which
        // uses the new logic with CMAKE_MSVC_RUNTIME_LIBRARY introduced in CMake 3.15.
        // https://github.com/rust-lang/cmake-rs/pull/30#issuecomment-2969758499
        if config.target_features.iter().any(|f| f == "crt-static") {
            boringssl_cmake.define("CMAKE_MSVC_RUNTIME_LIBRARY", "MultiThreaded");
        } else {
            boringssl_cmake.define("CMAKE_MSVC_RUNTIME_LIBRARY", "MultiThreadedDLL");
        }
    }

    if let Some(toolchain) = &config.env.cmake_toolchain_file {
        // The caller's toolchain owns compiler/platform selection. Explicit
        // sysroot, external-toolchain and CRT settings above still apply.
        boringssl_cmake.define("CMAKE_TOOLCHAIN_FILE", toolchain);
        return Ok(boringssl_cmake);
    }

    if config.host == config.target {
        if config.target == "aarch64-pc-windows-msvc" {
            // MSVC cannot assemble BoringSSL's Arm64 .S sources.
            boringssl_cmake.define("OPENSSL_NO_ASM", "YES");
        }
        return Ok(boringssl_cmake);
    }

    if should_use_cmake_cross_compilation(config) {
        boringssl_cmake
            .define("CMAKE_CROSSCOMPILING", "true")
            .define("CMAKE_C_COMPILER_TARGET", &config.target)
            .define("CMAKE_CXX_COMPILER_TARGET", &config.target)
            .define("CMAKE_ASM_COMPILER_TARGET", &config.target);
    }

    if !config.features.fips {
        if let Some(cc) = &config.env.cc {
            boringssl_cmake.define("CMAKE_C_COMPILER", cc);
        }
        if let Some(cxx) = &config.env.cxx {
            boringssl_cmake.define("CMAKE_CXX_COMPILER", cxx);
        }
    }

    configure_target_platform(config, &mut boringssl_cmake)?;
    Ok(boringssl_cmake)
}

#[cfg(feature = "source-build")]
fn configure_target_platform(
    config: &Config,
    boringssl_cmake: &mut cmake::Config,
) -> io::Result<()> {
    let src_path = &config.source_dir;
    // Add platform-specific parameters for cross-compilation.
    match &*config.target_os {
        "android" => {
            // We need ANDROID_NDK_HOME to be set properly.
            let android_ndk_home =
                config.env.android_ndk_home.as_ref().ok_or_else(|| {
                    io::Error::other("Please set ANDROID_NDK_HOME for Android build")
                })?;
            for (name, value) in cmake_params_android(config) {
                eprintln!("android arch={} add {name}={value}", config.target_arch);
                boringssl_cmake.define(name, value);
            }
            let toolchain_file = android_ndk_home.join("build/cmake/android.toolchain.cmake");
            eprintln!("android toolchain={}", toolchain_file.display());
            boringssl_cmake.define("CMAKE_TOOLCHAIN_FILE", toolchain_file);

            // 21 is the minimum level tested. You can give higher value.
            boringssl_cmake.define("CMAKE_SYSTEM_VERSION", "21");
            boringssl_cmake.define("CMAKE_ANDROID_STL_TYPE", "c++_shared");
        }

        "macos" => {
            for (name, value) in cmake_params_apple(config) {
                eprintln!("macos arch={} add {name}={value}", config.target_arch);
                boringssl_cmake.define(name, value);
            }
        }

        "ios" => {
            for (name, value) in cmake_params_apple(config) {
                eprintln!("ios arch={} add {name}={value}", config.target_arch);
                boringssl_cmake.define(name, value);
            }

            // Bitcode is always on.
            let bitcode_cflag = "-fembed-bitcode";

            // Hack for Xcode 10.1.
            let target_cflag = if config.target_arch == "x86_64" {
                "-target x86_64-apple-ios-simulator"
            } else {
                ""
            };

            let cflag = format!("{bitcode_cflag} {target_cflag}");
            boringssl_cmake.define("CMAKE_ASM_FLAGS", &cflag);
            boringssl_cmake.cflag(&cflag);
        }

        "tvos" => {
            // Unlike the `ios` arm above, no bitcode flag: bitcode was deprecated in
            // Xcode 14 and the tvOS targets postdate it, so the SDK never wants it.
            for (name, value) in cmake_params_apple(config) {
                eprintln!("tvos arch={} add {name}={value}", config.target_arch);
                boringssl_cmake.define(name, value);
            }
        }

        "windows" if config.host.contains("windows") => {
            // BoringSSL's CMakeLists.txt isn't set up for cross-compiling using Visual Studio.
            // Disable assembly support so that it at least builds.
            boringssl_cmake.define("OPENSSL_NO_ASM", "YES");
        }

        "linux" => match &*config.target_arch {
            "x86" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    // `src_path` can be a path relative to the manifest dir, but
                    // cmake hates that.
                    config
                        .manifest_dir
                        .join(src_path)
                        .join("util/32-bit-toolchain.cmake")
                        .as_os_str(),
                );
            }
            "aarch64" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    config
                        .manifest_dir
                        .join("cmake/aarch64-linux.cmake")
                        .as_os_str(),
                );
            }
            "arm" => {
                boringssl_cmake.define(
                    "CMAKE_TOOLCHAIN_FILE",
                    config
                        .manifest_dir
                        .join("cmake/armv7-linux.cmake")
                        .as_os_str(),
                );
            }
            _ => {
                println!(
                    "cargo:warning=no toolchain file configured by btls-sys for {}",
                    config.target
                );
            }
        },

        _ => {}
    }

    Ok(())
}

#[cfg(feature = "source-build")]
fn pick_best_android_ndk_toolchain(toolchains_dir: &Path) -> io::Result<OsString> {
    let toolchains = fs::read_dir(toolchains_dir)?.collect::<Result<Vec<_>, _>>()?;
    // First look for one of the toolchains that Google has documented.
    // https://developer.android.com/ndk/guides/other_build_systems
    for known_toolchain in ["linux-x86_64", "darwin-x86_64", "windows-x86_64"] {
        if let Some(toolchain) = toolchains
            .iter()
            .find(|entry| entry.file_name() == known_toolchain)
        {
            return Ok(toolchain.file_name());
        }
    }
    // Then fall back to any subdirectory, in case Google has added support for a new host.
    // (Maybe there's a linux-aarch64 toolchain now.)
    if let Some(toolchain) = toolchains
        .into_iter()
        .find(|entry| entry.file_type().is_ok_and(|ty| ty.is_dir()))
    {
        return Ok(toolchain.file_name());
    }
    // Finally give up.
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        "no subdirectories at given path",
    ))
}

#[cfg(feature = "source-build")]
fn get_extra_clang_args_for_bindgen(
    config: &Config,
) -> Result<Vec<String>, Box<dyn std::error::Error>> {
    let mut params = Vec::new();

    // Add platform-specific parameters.
    match &*config.target_os {
        "ios" | "macos" | "tvos" => {
            // When cross-compiling for Apple targets, tell bindgen to use SDK sysroot,
            // and *don't* use system headers of the host macOS.
            let sdk = get_apple_sdk_name(config)?;
            let output =
                run_command(Command::new("xcrun").args(["--show-sdk-path", "--sdk", sdk]))?;
            let sysroot = std::str::from_utf8(&output.stdout)?;
            params.push("-isysroot".to_string());
            params.push(sysroot.trim_end().to_owned());
        }
        "android" => {
            let mut android_sysroot = config
                .env
                .android_ndk_home
                .clone()
                .ok_or("Please set ANDROID_NDK_HOME for Android build")?;

            android_sysroot.extend(["toolchains", "llvm", "prebuilt"]);

            let toolchain = pick_best_android_ndk_toolchain(&android_sysroot)?;
            android_sysroot.push(toolchain);
            android_sysroot.push("sysroot");
            params.push("--sysroot".to_string());
            params.push(
                android_sysroot
                    .to_str()
                    .ok_or("Android sysroot path is not Unicode")?
                    .to_owned(),
            );
        }
        _ => {}
    }

    Ok(params)
}

#[cfg(feature = "source-build")]
fn ensure_patches_applied(config: &Config) -> io::Result<()> {
    if config.env.assume_patched {
        println!(
            "cargo:warning=skipping git patches application, provided\
            native BoringSSL is expected to have the patches included"
        );
        return Ok(());
    }

    // Keep the lock handle alive until patch application completes, including
    // error paths. Do not truncate or replace the shared lockfile inode.
    let lock_file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(config.out_dir.join(".patch_lock"))?;
    lock_file.lock()?;
    let src_path = &config.source_dir;
    let has_git = src_path.join(".git").exists();

    // NOTE: init git in the copied files, so we can apply patches
    if !has_git {
        run_command(Command::new("git").arg("init").current_dir(src_path))?;
    }

    for patch in patches::series()? {
        if config.features.enables_patch(patch.condition) {
            println!("cargo:warning=applying {} to BoringSSL", patch.file);
            apply_patch(config, patch.file)?;
        }
    }

    Ok(())
}

#[cfg(feature = "source-build")]
fn apply_patch(config: &Config, patch_name: &str) -> io::Result<()> {
    let src_path = &config.source_dir;
    #[cfg(not(windows))]
    let cmd_path = config
        .manifest_dir
        .join("patches")
        .join(patch_name)
        .canonicalize()?;

    #[cfg(windows)]
    let cmd_path = config.manifest_dir.join("patches").join(patch_name);

    let mut args = vec!["apply", "-v", "--whitespace=fix"];

    // non-bazel versions of BoringSSL have no src/ dir
    if config.is_bazel {
        args.push("-p2");
    }

    run_command(
        Command::new("git")
            .args(&args)
            .arg(cmd_path)
            .current_dir(src_path),
    )?;

    Ok(())
}

#[cfg(feature = "source-build")]
fn run_command(command: &mut Command) -> io::Result<Output> {
    let out = command.output().map_err(|e| {
        io::Error::new(
            e.kind(),
            format!(
                "can't run {}: {e}\n{command:?} failed",
                command.get_program().to_string_lossy(),
            ),
        )
    })?;

    io::stderr().write_all(&out.stderr)?;
    io::stdout().write_all(&out.stdout)?;

    if !out.status.success() {
        let err = out.status.code().map_or_else(
            || format!("{command:?} was terminated by signal"),
            |code| format!("{command:?} exited with status: {code}"),
        );

        return Err(io::Error::other(err));
    }

    Ok(out)
}

#[cfg(feature = "source-build")]
fn build_boringssl(config: &Config) -> io::Result<PathBuf> {
    let mut cfg = get_boringssl_cmake_config(config)?;

    let num_jobs = std::env::var("NUM_JOBS").ok().or_else(|| {
        std::thread::available_parallelism()
            .ok()
            .map(|t| t.to_string())
    });
    if let Some(num_jobs) = num_jobs {
        cfg.env("CMAKE_BUILD_PARALLEL_LEVEL", num_jobs);
    }

    if config.features.fips {
        cfg.define("CMAKE_C_COMPILER", "clang")
            .define("CMAKE_CXX_COMPILER", "clang++")
            .define("CMAKE_ASM_COMPILER", "clang")
            .define("FIPS", "1");
    }

    if config.features.prefix_symbols {
        cfg.define("CMAKE_POSITION_INDEPENDENT_CODE", "ON");
    }

    cache::apply(config, &mut cfg);
    if config.linux_cxx_runtime() {
        // Use an explicit output directory so the CMake query and reply refer
        // to precisely the native build whose archives we link.
        let out = config.out_dir.join("native-cxx");
        let toolchain = config
            .env
            .cmake_toolchain_file
            .as_ref()
            .map(|path| {
                println!("cargo:rerun-if-changed={}", path.display());
                fs::read(path)
            })
            .transpose()?;
        let identity = format!(
            "{:?}",
            (
                config.source_dir.canonicalize()?,
                &config.target,
                &config.host,
                &config.env.native_environment,
                &config.env.sysroot,
                &config.env.compiler_external_toolchain,
                &config.env.cmake_toolchain_file,
                toolchain,
            )
        );
        cxx_runtime::prepare_configure(&out, identity.as_bytes())?;
        cfg.out_dir(&out);
        cxx_runtime::request_toolchains(&out.join("build"))?;
    }

    // BoringSSL's ssl target already depends on crypto.
    let path = cfg.build_target("ssl").build();
    let build_dir = path.join("build");
    Ok(if build_dir.exists() { build_dir } else { path })
}

#[cfg(feature = "source-build")]
fn get_cpp_runtime_lib(config: &Config) -> io::Result<Option<&str>> {
    if let Some(cpp_lib) = &config.env.cpp_runtime_lib {
        let name = cpp_lib
            .to_str()
            .filter(|name| !name.is_empty() && !name.contains(['\n', '\r']))
            .ok_or_else(|| {
                io::Error::other("BORING_BSSL_RUST_CPPLIB must be a nonempty Unicode library name")
            })?;
        return Ok(Some(name));
    }

    Ok(match &*config.target_os {
        "macos" | "ios" | "tvos" | "freebsd" | "openbsd" => Some("c++"),
        "android" => Some("c++_shared"),
        _ if config.unix || config.target_env == "gnu" => Some("stdc++"),
        _ => None,
    })
}

/// Copies built `BoringSSL` artifacts (libraries and patched headers) into a
/// user-specified directory. This is intended for producing a pre-built package.
///
/// The destination directory must exist and be empty. Writes:
///
///   - `lib/` containing both platform-native static archives
///   - `lib/bcm.o` (if the FIPS build produces a separate module object)
///   - `include/openssl/...` (patched headers)
///   - `bindings.rs` and `btls-native.json` (target-specific Rust ABI)
#[cfg(feature = "source-build")]
fn install_artifacts(
    config: &Config,
    install_dir: &Path,
    bssl_build_dir: &Path,
    archives: &[PathBuf; 2],
    runtime: &LinkRuntime,
    generator: &serde_json::Value,
) -> Result<(), Box<dyn std::error::Error>> {
    let install_dir = match install_dir.canonicalize() {
        Ok(dir) if dir.read_dir().is_ok_and(|mut d| d.next().is_none()) => dir,
        dir => {
            let path = dir.as_deref().unwrap_or(install_dir).display();
            return Err(format!("{path} must be an empty dir").into());
        }
    };

    let lib_dir = install_dir.join("lib");
    fs::create_dir(&lib_dir)?;

    for archive in archives {
        let name = archive
            .file_name()
            .ok_or("native archive has no file name")?;
        fs::copy(archive, lib_dir.join(name))?;
    }
    if let LinkRuntime::Static(archives) = runtime {
        cxx_runtime::export_archives(&lib_dir, archives)?;
    }
    if config.features.fips {
        let module = bssl_build_dir.join("bcm.o");
        if module.is_file() {
            fs::copy(&module, lib_dir.join("bcm.o"))?;
        }
    }

    copy_tree::copy_tree(&get_include_path(config)?, &install_dir.join("include"))?;
    fs::copy(
        config.out_dir.join(package::BINDINGS),
        install_dir.join(package::BINDINGS),
    )?;
    package::write(
        &install_dir,
        &package_contract(config),
        runtime.dynamic_name(),
        generator,
    )?;

    eprintln!(
        "installed BoringSSL artifacts into {}",
        install_dir.display()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("boring-sys failed: {e}");
            println!(
                "cargo::error={}",
                e.to_string().trim_ascii().replace('\n', "\ncargo::error=")
            );
            ExitCode::FAILURE
        }
    }
}

fn package_contract(config: &Config) -> serde_json::Value {
    // These are the native ABI/patch switches, not Rust-only API switches.
    let features = &config.features;
    serde_json::json!({
        "btls_version": env!("CARGO_PKG_VERSION"),
        "target": config.target,
        "crt_static": config.target_features.iter().any(|f| f == "crt-static"),
        "static_cxx_runtime": config.static_cxx_runtime(),
        "fips": features.fips,
        "rpk": features.rpk,
        "underscore_wildcards": features.underscore_wildcards,
        "prefix_symbols": features.prefix_symbols,
        "allow_crl_extensions_bad_version": features.allow_crl_extensions_bad_version,
        "relax_cert_validation": features.relax_cert_validation,
    })
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let config = Config::from_env()?;
    emit_rerun_if_changed(&config);
    if let Some(path) = &config.env.path {
        // The entire package was produced with matching native archives and
        // declarations. Never invoke bindgen, CMake, or patch tools here.
        let dynamic = package::install(path, &config.out_dir, &package_contract(&config))?;
        let archives = find_archives(path, &config.target_env, None)?;
        let runtime = if config.static_cxx_runtime() {
            if dynamic.is_some() {
                return Err("static native package declares a dynamic runtime".into());
            }
            LinkRuntime::Static(resolve_static_runtime(&config, None, &archives)?)
        } else {
            if let Some(explicit) = &config.env.cpp_runtime_lib
                && dynamic.as_deref().map(std::ffi::OsStr::new) != Some(explicit.as_os_str())
            {
                return Err("C++ runtime override conflicts with packaged runtime".into());
            }
            dynamic.map_or(LinkRuntime::None, |name| LinkRuntime::Dynamic {
                name,
                directory: None,
            })
        };
        if !config.env.docs_rs {
            emit_link_directives(&config, &archives, &runtime)?;
        }
        fs::write(config.out_dir.join("bindings_module.rs"), GENERATED_MODULE)?;
        return Ok(());
    }

    #[cfg(feature = "source-build")]
    {
        build_from_source(&config)
    }
    #[cfg(not(feature = "source-build"))]
    {
        Err(
            "enable source-build for a source build, or provide an exported BTLS native package"
                .into(),
        )
    }
}

#[cfg(feature = "source-build")]
fn build_from_source(config: &Config) -> Result<(), Box<dyn std::error::Error>> {
    prepare_source(config)?;
    ensure_patches_applied(config)?;
    if config.features.prefix_symbols && !config.env.docs_rs {
        regenerate_prefix_symbols(&config.source_dir, &config.out_dir)
            .map_err(|e| format!("could not generate BoringSSL's prefixed symbol list: {e}"))?;
    }

    let build_dir = if !config.env.docs_rs || config.env.export_to_install_dir.is_some() {
        Some(build_boringssl(config)?)
    } else {
        None
    };
    let native = build_dir
        .as_ref()
        .map(|dir| -> io::Result<_> {
            let archives = find_archives(dir, &config.target_env, msvc_lib_subdir(config)?)?;
            let runtime = source_runtime(config, dir, &archives)?;
            Ok((archives, runtime))
        })
        .transpose()?;
    if let Some((archives, runtime)) = &native
        && !config.env.docs_rs
    {
        emit_link_directives(config, archives, runtime)?;
        if config.features.prefix_symbols {
            audit_prefixed_symbols(&config.source_dir, archives, &config.target_os)
                .map_err(|e| format!("BoringSSL's prefixed symbol audit failed: {e}"))?;
        }
    }
    let generator =
        generate_bindings(config).map_err(|e| format!("could not generate bindings: {e}"))?;
    if let Some(install_dir) = &config.env.export_to_install_dir {
        let (archives, runtime) = native.as_ref().ok_or("missing native build artifacts")?;
        install_artifacts(
            config,
            install_dir,
            build_dir
                .as_deref()
                .ok_or("missing native build directory")?,
            archives,
            runtime,
            &generator,
        )
        .map_err(|e| format!("install artifacts failed: {e}"))?;
    }
    Ok(())
}

fn emit_rerun_if_changed(config: &Config) {
    if let Some(path) = &config.env.path {
        println!("cargo:rerun-if-changed={}", path.display());
    } else {
        println!("cargo:rerun-if-changed=patches");
        if let Some(path) = &config.env.source_path {
            println!("cargo:rerun-if-changed={}", path.display());
        } else {
            println!("cargo:rerun-if-changed=deps/boringssl");
        }
    }
}

fn resolve_static_runtime(
    config: &Config,
    compiler: Option<&cxx_runtime::Toolchain>,
    archives: &[PathBuf; 2],
) -> io::Result<Vec<PathBuf>> {
    let explicit = config
        .env
        .cpp_runtime_lib
        .as_ref()
        .map(|name| {
            name.to_str()
                .ok_or_else(|| io::Error::other("C++ runtime name is not Unicode"))
        })
        .transpose()?;
    let directories = archives
        .iter()
        .filter_map(|path| path.parent())
        .map(Path::canonicalize)
        .collect::<io::Result<Vec<_>>>()?;
    cxx_runtime::resolve(compiler, &directories, explicit)
}

enum LinkRuntime {
    None,
    Static(Vec<PathBuf>),
    Dynamic {
        name: String,
        directory: Option<PathBuf>,
    },
}

impl LinkRuntime {
    #[cfg(feature = "source-build")]
    fn dynamic_name(&self) -> Option<&str> {
        match self {
            Self::Dynamic { name, .. } => Some(name),
            _ => None,
        }
    }
}

#[cfg(feature = "source-build")]
fn source_runtime(
    config: &Config,
    build: &Path,
    archives: &[PathBuf; 2],
) -> io::Result<LinkRuntime> {
    if config.static_cxx_runtime() {
        return resolve_static_runtime(config, Some(&cxx_runtime::toolchain(build)?), archives)
            .map(LinkRuntime::Static);
    }
    if config.linux_cxx_runtime() && config.env.cpp_runtime_lib.is_none() {
        let compiler = cxx_runtime::toolchain(build)?;
        let name = cxx_runtime::dynamic_name(&compiler)?;
        return Ok(LinkRuntime::Dynamic {
            name: name.into(),
            directory: cxx_runtime::dynamic_directory(&compiler, name).map(Path::to_path_buf),
        });
    }
    Ok(
        get_cpp_runtime_lib(config)?.map_or(LinkRuntime::None, |name| LinkRuntime::Dynamic {
            name: name.into(),
            directory: None,
        }),
    )
}

fn emit_link_directives(
    config: &Config,
    archives: &[PathBuf; 2],
    runtime: &LinkRuntime,
) -> io::Result<()> {
    let mut previous = None;
    for archive in archives {
        let parent = archive
            .parent()
            .ok_or_else(|| io::Error::other("native archive has no parent"))?;
        if previous != Some(parent) {
            println!("cargo:rustc-link-search=native={}", parent.display());
            previous = Some(parent);
        }
    }

    println!("cargo:rustc-link-lib=static=ssl");
    println!("cargo:rustc-link-lib=static=crypto");
    match runtime {
        LinkRuntime::Static(archives) => cxx_runtime::emit(&config.out_dir, archives)?,
        LinkRuntime::Dynamic { name, directory } => {
            if let Some(directory) = directory {
                println!("cargo:rustc-link-search=native={}", directory.display());
            }
            println!("cargo:rustc-link-lib={name}");
        }
        LinkRuntime::None => {}
    }
    if config.target_os == "windows" {
        println!("cargo:rustc-link-lib=advapi32");
    }
    Ok(())
}

#[cfg(feature = "source-build")]
fn check_include_path(path: PathBuf) -> Result<PathBuf, String> {
    if path.join("openssl").join("x509v3.h").exists() {
        Ok(path)
    } else {
        Err(format!(
            "Include path {} {}",
            path.display(),
            if path.exists() {
                "does not have expected openssl/x509v3.h"
            } else {
                "does not exist"
            }
        ))
    }
}

#[cfg(feature = "source-build")]
fn get_include_path(config: &Config) -> Result<PathBuf, String> {
    let src_path = &config.source_dir;
    check_include_path(src_path.join("include"))
        .or_else(|_| check_include_path(src_path.join("src").join("include")))
}

#[cfg(feature = "source-build")]
fn generate_bindings(config: &Config) -> Result<serde_json::Value, Box<dyn std::error::Error>> {
    let include_path = get_include_path(config)?;

    let target_rust_version = bindgen::RustTarget::stable(100, 0)
        .map_err(|e| format!("bindgen does not recognize target rust version: {e}"))?;

    let mut builder = bindgen::Builder::default()
        .rust_target(target_rust_version)
        .rust_edition(bindgen::RustEdition::Edition2024)
        .derive_copy(true)
        .derive_debug(true)
        .derive_default(true)
        .derive_eq(false)
        .derive_partialeq(false)
        .default_enum_style(bindgen::EnumVariation::NewType {
            is_bitfield: false,
            is_global: false,
        })
        .default_macro_constant_type(bindgen::MacroTypeVariation::Signed)
        .generate_comments(true)
        .fit_macro_constants(false)
        .size_t_is_usize(true)
        .layout_tests(config.env.debug.is_some())
        .merge_extern_blocks(true)
        .prepend_enum_name(true)
        .blocklist_type("max_align_t") // Not supported by bindgen on all targets, not used by BoringSSL
        // The C allocator functions are clang builtins, and libclang reports
        // them without the `size_t` typedef, so bindgen emits `c_ulong` instead
        // of `usize` (https://github.com/rust-lang/rust-bindgen/issues/1770).
        // Rust 1.99 flags such declarations of runtime symbols
        // (`suspicious_runtime_symbol_definitions`). Use `libc` for these.
        .blocklist_function("malloc|calloc|realloc|free")
        // Only BoringSSL's own declarations, not transitive system headers. Match any
        // `openssl/` directory, as `BORING_BSSL_INCLUDE_PATH` need not end in `include`.
        .allowlist_file(r".*[/\\]openssl[/\\].*")
        .opaque_type("FILE")
        .clang_args(get_extra_clang_args_for_bindgen(config)?)
        .clang_arg("-I")
        .clang_arg(include_path.display().to_string());

    if let Some(sysroot) = &config.env.sysroot {
        builder = builder
            .clang_arg("--sysroot")
            .clang_arg(sysroot.display().to_string());

        // we need to add special platform header file with env for support cross building
        let target_include_dir = sysroot.join(format!(
            "usr/include/{}-{}-{}",
            config.target_arch, config.target_os, config.target_env
        ));
        if target_include_dir.is_dir() {
            builder = builder
                .clang_arg("-I")
                .clang_arg(target_include_dir.display().to_string());
        }
    }

    if config.features.prefix_symbols {
        builder = builder.parse_callbacks(Box::new(PrefixCallback::new(
            &config.target_os,
            &config.target_arch,
        )));
    }

    let builder = bindgen_headers(builder, &include_path)?;
    let extra_args = [
        format!("BINDGEN_EXTRA_CLANG_ARGS_{}", config.target),
        format!(
            "BINDGEN_EXTRA_CLANG_ARGS_{}",
            config.target.replace('-', "_")
        ),
        "BINDGEN_EXTRA_CLANG_ARGS".into(),
    ];
    for name in extra_args
        .iter()
        .map(String::as_str)
        .chain(["LIBCLANG_PATH", "CLANG_PATH"])
    {
        println!("cargo:rerun-if-env-changed={name}");
    }

    // Record the producer's generator coordinates only for explicit exports.
    // The consumer does not need clang or its sysroot.
    let generator = if config.env.export_to_install_dir.is_some() {
        serde_json::json!({
            "clang": bindgen::clang_version().full,
            "arguments": builder.command_line_flags(),
            "extra_clang_arguments": extra_args.iter().find_map(|name| std::env::var(name).ok()),
            "native_arguments": config.env.native_environment.iter()
                .filter(|(name, _)| name.starts_with("CC") || name.starts_with("CXX") || name.starts_with("CFLAGS") || name.starts_with("ASMFLAGS") || name.starts_with("CMAKE_TOOLCHAIN_FILE") || name.starts_with("CMAKE_SYSROOT"))
                .filter_map(|(name, value)| value.as_ref().map(|value| (name, value.to_string_lossy())))
                .collect::<std::collections::BTreeMap<_, _>>(),
        })
    } else {
        serde_json::Value::Null
    };
    let bindings = builder.generate()?;
    let mut source_code = Vec::new();
    bindings
        .write(&mut source_code)
        .map_err(|e| format!("Couldn't serialize bindings: {e}"))?;
    ensure_err_lib_enum_is_named(&mut source_code);
    let bindings_path = config.out_dir.join("bindings.rs");
    fs::write(&bindings_path, source_code).map_err(|e| {
        format!(
            "Couldn't write bindings to {}: {e}",
            bindings_path.display()
        )
    })?;
    fs::write(config.out_dir.join("bindings_module.rs"), GENERATED_MODULE)?;
    Ok(generator)
}

// The generator emits the C ABI unchanged. These exceptions are limited to the
// generated declarations and bindgen's generated helper implementations.
const GENERATED_MODULE: &str = r#"
#[allow(
    clippy::allow_attributes_without_reason,
    clippy::branches_sharing_code,
    clippy::cast_lossless,
    clippy::cast_possible_truncation,
    clippy::cast_possible_wrap,
    clippy::default_trait_access,
    clippy::derive_partial_eq_without_eq,
    clippy::manual_div_ceil,
    clippy::missing_const_for_fn,
    clippy::missing_safety_doc,
    clippy::must_use_candidate,
    clippy::ptr_as_ptr,
    clippy::ptr_offset_with_cast,
    clippy::pub_underscore_fields,
    clippy::redundant_static_lifetimes,
    clippy::semicolon_if_nothing_returned,
    clippy::too_many_arguments,
    clippy::undocumented_unsafe_blocks,
    clippy::unreadable_literal,
    clippy::struct_field_names,
    clippy::upper_case_acronyms,
    clippy::use_self,
    clippy::used_underscore_binding,
    clippy::used_underscore_items,
    clippy::useless_transmute,
    dead_code,
    improper_ctypes,
    non_camel_case_types,
    non_snake_case,
    non_upper_case_globals,
    unknown_lints,
    unnecessary_transmutes,
    unused_imports,
    reason = "Generated by bindgen from BoringSSL headers; C names, layout and generated helper code are not handwritten Rust."
)]
mod generated {
    include!("bindings.rs");
}
"#;

#[cfg(feature = "source-build")]
fn bindgen_headers(
    mut builder: bindgen::Builder,
    include_path: &Path,
) -> Result<bindgen::Builder, Box<dyn std::error::Error>> {
    let must_have_headers = [
        "aes.h",
        "asn1_mac.h",
        "asn1t.h",
        "blake2.h",
        "blowfish.h",
        "cast.h",
        "chacha.h",
        "cmac.h",
        "cpu.h",
        "curve25519.h",
        "des.h",
        "dtls1.h",
        "err.h",
        "hkdf.h",
        "hpke.h",
        "ossl_typ.h",
        "pkcs12.h",
        "poly1305.h",
        // `src/lib.rs` re-exports `CRYPTO_tls1_prf` from this header unconditionally, so
        // a missing one should fail here rather than as an unresolved import later.
        "tls_prf.h",
        "x509v3.h",
    ];
    let headers = [
        "hmac.h",
        "hrss.h",
        "md4.h",
        "md5.h",
        "mldsa.h",
        "mlkem.h",
        "obj_mac.h",
        "objects.h",
        "opensslv.h",
        "rand.h",
        "rc4.h",
        "ripemd.h",
        "siphash.h",
        "srtp.h",
        "trust_token.h",
    ];
    for (i, header) in must_have_headers.into_iter().chain(headers).enumerate() {
        let header_path = include_path.join("openssl").join(header);
        if header_path.exists() {
            builder = builder.header(
                header_path
                    .to_str()
                    .ok_or("BoringSSL header path is not Unicode")?,
            );
        } else {
            let err = format!(
                "'openssl/{header}' is missing from '{}'. The include path may be incorrect or contain an outdated version of OpenSSL/BoringSSL",
                include_path.display()
            );
            if i < must_have_headers.len() {
                return Err(err.into());
            }
            println!("cargo::warning={err}");
        }
    }

    Ok(builder)
}

/// err.h has anonymous `enum { ERR_LIB_NONE = 1 }`, which makes a dodgy `_bindgen_ty_1` name
#[cfg(feature = "source-build")]
fn ensure_err_lib_enum_is_named(source_code: &mut Vec<u8>) {
    let src = String::from_utf8_lossy(source_code);
    let enum_type = src
        .split_once("ERR_LIB_SSL:")
        .and_then(|(_, def)| Some(def.split_once('=')?.0))
        .unwrap_or("_bindgen_ty_1");

    source_code.extend_from_slice(
        format!("\n/// Newtype for [`ERR_LIB_SSL`] constants\npub use {enum_type} as ErrLib;\n")
            .as_bytes(),
    );
}
