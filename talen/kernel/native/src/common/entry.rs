//! Entry configuration (`config.toml`): single-instance vs manifest mode,
//! process-level logging sections, and manifest expansion.
//!
//! The entry file is the one file the node always reads. Its top-level shape
//! decides the mode:
//!
//! * no `instance` key — the traditional single-instance network config, with
//!   optional `[console_logger]` / `[file_logger]` sections;
//! * `instance = ["a.toml", ...]` — a manifest that only carries the instance
//!   list and the process-level logging sections; every entry is an ordinary
//!   network config file.
//!
//! Parsing is strict in both modes: unknown keys inside the logging sections
//! and any unexpected top-level key in manifest mode are errors, not warnings.

use std::{
    collections::HashMap,
    path::{Path, PathBuf},
};

use anyhow::Context as _;
use log::LevelFilter;
use serde::Deserialize;

use super::config::{ConfigLoader as _, TomlConfigLoader};
use talen_core::config::AccessControlConfig;

/// Default endpoint name; a non-default pipe names the log file `talen-<pipe>.log`.
pub const DEFAULT_PIPE: &str = "talen";
pub const DEFAULT_LOG_FILE: &str = "talen.log";
pub const DEFAULT_LOG_SIZE_MB: u64 = 100;
pub const DEFAULT_LOG_COUNT: usize = 10;

/// Handle the kernel returns when an instance starts; re-exported so the
/// product crate can name it without a direct `uuid` dependency.
pub type InstanceId = uuid::Uuid;

/// Logging overrides from the command line. Every field is `None` when the
/// operator did not pass the corresponding flag, so the config file (or the
/// built-in default) keeps deciding that field.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LogOverrides {
    pub console: Option<LevelFilter>,
    pub file: Option<LevelFilter>,
    pub dir: Option<PathBuf>,
    pub file_name: Option<String>,
    pub size_mb: Option<u64>,
    pub count: Option<usize>,
}

/// Fully resolved logging options, ready for [`crate::common::log`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedLogOptions {
    /// Console level; `Some(LevelFilter::Off)` disables the console. `None`
    /// keeps the library default (only the `CORE` target at info).
    pub console: Option<LevelFilter>,
    /// File level; [`LevelFilter::Off`] disables the rolling file sink.
    pub file: LevelFilter,
    pub dir: PathBuf,
    pub file_name: String,
    pub size_mb: u64,
    pub count: usize,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EntryMode {
    Single,
    Manifest,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct ConsoleLoggerSection {
    #[serde(default)]
    level: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct FileLoggerSection {
    #[serde(default)]
    level: Option<String>,
    #[serde(default)]
    dir: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    size_mb: Option<u64>,
    #[serde(default)]
    count: Option<usize>,
}

#[derive(Debug, Clone, Default)]
struct LogSections {
    console: Option<ConsoleLoggerSection>,
    file: Option<FileLoggerSection>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct ManifestFile {
    instance: Vec<String>,
    #[serde(default)]
    console_logger: Option<ConsoleLoggerSection>,
    #[serde(default)]
    file_logger: Option<FileLoggerSection>,
}

/// Parsed entry configuration.
#[derive(Debug, Clone)]
pub struct EntryConfig {
    mode: EntryMode,
    source: String,
    instances: Vec<String>,
    log: LogSections,
    /// Single mode keeps the text it was parsed from so the caller does not
    /// have to read the file a second time.
    single_text: Option<String>,
}

impl EntryConfig {
    pub fn mode(&self) -> EntryMode {
        self.mode
    }

    /// Raw `instance` entries in manifest mode; `None` in single mode.
    pub fn manifest_instances(&self) -> Option<&[String]> {
        (self.mode == EntryMode::Manifest).then_some(self.instances.as_slice())
    }

    pub fn source(&self) -> &str {
        &self.source
    }
}

/// One instance file (or the single-instance entry text) expanded into a
/// validated loader.
#[derive(Debug, Clone)]
pub struct LoadedInstance {
    pub index: usize,
    /// Raw `instance` string in manifest mode, or the entry path in single mode.
    pub entry: String,
    /// Path used for diagnostics and as the loader's source name.
    pub path: PathBuf,
    pub instance_name: String,
    pub config: TomlConfigLoader,
}

/// Everything an install-time check needs: parsed entry, resolved logging and
/// all expanded instances.
pub struct ValidatedEntry {
    pub entry: EntryConfig,
    pub log: ResolvedLogOptions,
    pub instances: Vec<LoadedInstance>,
}

const MANIFEST_KEYS: [&str; 3] = ["instance", "console_logger", "file_logger"];
const INSTANCE_FORBIDDEN_KEYS: [&str; 3] = ["instance", "console_logger", "file_logger"];

/// Parses the entry text, deciding the mode from the presence of `instance`.
pub fn parse_entry(text: &str, source: &str) -> anyhow::Result<EntryConfig> {
    let table: toml::Table =
        toml::from_str(text).with_context(|| format!("{source}: config is not valid TOML"))?;
    if table.contains_key("instance") {
        parse_manifest(text, &table, source)
    } else {
        parse_single(text, &table, source)
    }
}

fn parse_manifest(text: &str, table: &toml::Table, source: &str) -> anyhow::Result<EntryConfig> {
    let unexpected: Vec<&str> = table
        .keys()
        .map(String::as_str)
        .filter(|key| !MANIFEST_KEYS.contains(key))
        .collect();
    if !unexpected.is_empty() {
        let keys = unexpected
            .iter()
            .map(|key| format!("`{key}`"))
            .collect::<Vec<_>>()
            .join(", ");
        anyhow::bail!(
            "{source}: manifest mode does not accept top-level key(s) {keys}; only \
             `instance`, `console_logger` and `file_logger` are allowed — put network \
             settings in the instance files"
        );
    }

    let manifest: ManifestFile = toml::from_str(text)
        .with_context(|| format!("{source}: invalid manifest configuration"))?;
    if manifest.instance.is_empty() {
        anyhow::bail!("{source}: `instance` must list at least one instance file");
    }
    for (index, raw) in manifest.instance.iter().enumerate() {
        if raw.trim().is_empty() {
            anyhow::bail!("{source}: instance[{index}] is empty");
        }
    }

    let log = LogSections {
        console: manifest.console_logger,
        file: manifest.file_logger,
    };
    validate_sections(&log, source)?;
    Ok(EntryConfig {
        mode: EntryMode::Manifest,
        source: source.to_owned(),
        instances: manifest.instance,
        log,
        single_text: None,
    })
}

fn parse_single(text: &str, table: &toml::Table, source: &str) -> anyhow::Result<EntryConfig> {
    if table.contains_key("instances") {
        anyhow::bail!(
            "{source}: unknown top-level key `instances`; use `instance = [\"a.toml\", ...]` \
             to run multiple instances"
        );
    }

    let log = LogSections {
        console: parse_section(table, "console_logger", source)?,
        file: parse_section(table, "file_logger", source)?,
    };
    validate_sections(&log, source)?;
    Ok(EntryConfig {
        mode: EntryMode::Single,
        source: source.to_owned(),
        instances: Vec::new(),
        log,
        single_text: Some(text.to_owned()),
    })
}

fn parse_section<T>(table: &toml::Table, key: &str, source: &str) -> anyhow::Result<Option<T>>
where
    T: for<'de> Deserialize<'de> + Default,
{
    let Some(value) = table.get(key) else {
        return Ok(None);
    };
    let value_table = match value.as_table() {
        Some(value_table) => value_table,
        None => anyhow::bail!(
            "{source}: `{key}` must be a table; the logging section in a single-instance \
             config is active now — remove it or fix its fields"
        ),
    };
    // Round-trip through toml so the strict section type (with
    // `deny_unknown_fields`) reports exact unknown keys and value types.
    let rendered = toml::to_string(&toml::Value::Table(value_table.clone()))
        .with_context(|| format!("{source}: failed to re-serialize `[{key}]`"))?;
    toml::from_str::<T>(&rendered)
        .map(Some)
        .with_context(|| format!("{source}: invalid `[{key}]` section"))
}

fn validate_sections(log: &LogSections, source: &str) -> anyhow::Result<()> {
    if let Some(section) = &log.console {
        parse_section_level(source, "console_logger", section.level.as_deref())?;
    }
    if let Some(section) = &log.file {
        parse_section_level(source, "file_logger", section.level.as_deref())?;
        if let Some(dir) = &section.dir
            && dir.trim().is_empty()
        {
            anyhow::bail!("{source}: `[file_logger].dir` must not be empty");
        }
        if let Some(file) = &section.file
            && file.trim().is_empty()
        {
            anyhow::bail!("{source}: `[file_logger].file` must not be empty");
        }
        if section.size_mb == Some(0) {
            anyhow::bail!("{source}: `[file_logger].size_mb` must be at least 1");
        }
        if section.count == Some(0) {
            anyhow::bail!("{source}: `[file_logger].count` must be at least 1");
        }
    }
    Ok(())
}

fn parse_section_level(
    source: &str,
    section: &str,
    value: Option<&str>,
) -> anyhow::Result<Option<LevelFilter>> {
    let Some(value) = value else {
        return Ok(None);
    };
    value.parse::<LevelFilter>().map(Some).map_err(|_| {
        anyhow::anyhow!(
            "{source}: `[{section}].level`: unknown level {value:?} \
             (off, error, warn, info, debug, trace)"
        )
    })
}

/// Expands and validates every instance.
///
/// Manifest mode reads and validates all instance files before returning; any
/// failure rejects the whole manifest. Single mode reuses the cached text so
/// the entry file is only read once.
pub fn expand_instances(
    entry: &EntryConfig,
    config_path: &Path,
) -> anyhow::Result<Vec<LoadedInstance>> {
    match entry.mode {
        EntryMode::Single => {
            let text = entry
                .single_text
                .as_deref()
                .context("single-instance entry lost its cached text")?;
            let loader = TomlConfigLoader::new_from_str_with_source(&entry.source, text)?;
            let instance_name = loader.get_inst_name();
            Ok(vec![LoadedInstance {
                index: 0,
                entry: config_path.display().to_string(),
                path: config_path.to_path_buf(),
                instance_name,
                config: loader,
            }])
        }
        EntryMode::Manifest => {
            let source = &entry.source;
            let anchor = anchor_dir(config_path);
            let entry_canonical = std::fs::canonicalize(config_path).with_context(|| {
                format!(
                    "{source}: cannot resolve the entry config path {}",
                    config_path.display()
                )
            })?;
            let mut seen_paths: HashMap<PathBuf, usize> = HashMap::new();
            let mut seen_names: HashMap<String, usize> = HashMap::new();
            let mut loaded = Vec::with_capacity(entry.instances.len());

            for (index, raw) in entry.instances.iter().enumerate() {
                let raw_path = Path::new(raw);
                let resolved = if raw_path.is_absolute() {
                    raw_path.to_path_buf()
                } else {
                    anchor.join(raw_path)
                };
                let display = resolved.display();
                let entry_context = || format!("{source}: instance[{index}] {raw:?} ({display})");

                let canonical = std::fs::canonicalize(&resolved)
                    .with_context(|| format!("{}: cannot be read", entry_context()))?;
                if canonical == entry_canonical {
                    anyhow::bail!(
                        "{}: points to the entry config.toml itself; nested manifests are not \
                         allowed",
                        entry_context()
                    );
                }
                if let Some(previous) = seen_paths.get(&canonical) {
                    anyhow::bail!(
                        "{}: duplicates instance[{previous}] ({raw:?})",
                        entry_context()
                    );
                }
                seen_paths.insert(canonical, index);

                let text = std::fs::read_to_string(&resolved)
                    .with_context(|| format!("{}: failed to read", entry_context()))?;
                let table: toml::Table = toml::from_str(&text)
                    .with_context(|| format!("{}: not valid TOML", entry_context()))?;
                for key in INSTANCE_FORBIDDEN_KEYS {
                    if table.contains_key(key) {
                        anyhow::bail!(
                            "{}: must not contain `{key}`; the instance list and logging \
                             sections belong to the entry config.toml",
                            entry_context()
                        );
                    }
                }
                match table.get("instance_name").and_then(toml::Value::as_str) {
                    Some(name) if !name.trim().is_empty() => {}
                    _ => anyhow::bail!(
                        "{}: must set a non-empty `instance_name` (the default `\"default\"` \
                         would collide across instances)",
                        entry_context()
                    ),
                }

                let instance_dir = resolved
                    .parent()
                    .map(Path::to_path_buf)
                    .unwrap_or_else(|| PathBuf::from("."));
                let resolved_display = resolved.display().to_string();
                let loader = TomlConfigLoader::new_from_str_with_source(&resolved_display, &text)
                    .with_context(|| {
                    format!("{}: network configuration is invalid", entry_context())
                })?;
                // Relative paths inside an instance file belong to that file's
                // own directory, not to the process working directory.
                if let Some(credential_file) = loader.get_credential_file()
                    && credential_file.is_relative()
                {
                    loader.set_credential_file(Some(instance_dir.join(credential_file)));
                }
                if let Some(access_control) = loader.get_access_control()
                    && let Some(card_store_file) = access_control.card_store_file
                    && card_store_file.is_relative()
                {
                    loader.set_access_control(Some(AccessControlConfig {
                        card_store_file: Some(instance_dir.join(card_store_file)),
                        ..access_control
                    }));
                }
                let instance_name = loader.get_inst_name();
                if let Some(previous) = seen_names.get(&instance_name) {
                    anyhow::bail!(
                        "{}: reuses instance_name {instance_name:?} from instance[{previous}]; \
                         each instance needs a distinct name",
                        entry_context()
                    );
                }
                seen_names.insert(instance_name.clone(), index);
                loaded.push(LoadedInstance {
                    index,
                    entry: raw.clone(),
                    path: resolved,
                    instance_name,
                    config: loader,
                });
            }
            Ok(loaded)
        }
    }
}

/// Resolves the process-level logging options: CLI override > config section
/// > built-in default, field by field.
pub fn resolve_log_options(
    entry: &EntryConfig,
    config_path: &Path,
    pipe: &str,
    overrides: &LogOverrides,
) -> anyhow::Result<ResolvedLogOptions> {
    let source = &entry.source;
    let anchor = anchor_dir(config_path);
    let console_section = entry.log.console.as_ref();
    let file_section = entry.log.file.as_ref();

    let console = overrides
        .console
        .or(parse_section_level(
            source,
            "console_logger",
            console_section.and_then(|section| section.level.as_deref()),
        )?)
        .unwrap_or(LevelFilter::Info);
    let file = overrides
        .file
        .or(parse_section_level(
            source,
            "file_logger",
            file_section.and_then(|section| section.level.as_deref()),
        )?)
        .unwrap_or(LevelFilter::Info);

    // CLI `--log-dir` is relative to the working directory and is passed
    // through untouched; `file_logger.dir` is relative to config.toml.
    let dir = match &overrides.dir {
        Some(dir) => dir.clone(),
        None => match file_section.and_then(|section| section.dir.as_deref()) {
            Some(raw) => {
                let path = Path::new(raw);
                if path.is_absolute() {
                    path.to_path_buf()
                } else {
                    anchor.join(path)
                }
            }
            None => anchor,
        },
    };

    let file_name = match &overrides.file_name {
        Some(name) => name.clone(),
        None => file_section
            .and_then(|section| section.file.clone())
            .unwrap_or_else(|| default_log_file(pipe)),
    };
    if file_name.trim().is_empty() {
        anyhow::bail!("{source}: log file name must not be empty");
    }

    let size_mb = overrides
        .size_mb
        .or(file_section.and_then(|section| section.size_mb))
        .unwrap_or(DEFAULT_LOG_SIZE_MB);
    if size_mb == 0 {
        anyhow::bail!("{source}: `[file_logger].size_mb` / `--log-size-mb` must be at least 1");
    }
    let count = overrides
        .count
        .or(file_section.and_then(|section| section.count))
        .unwrap_or(DEFAULT_LOG_COUNT);
    if count == 0 {
        anyhow::bail!("{source}: `[file_logger].count` / `--log-count` must be at least 1");
    }

    Ok(ResolvedLogOptions {
        console: Some(console),
        file,
        dir,
        file_name,
        size_mb,
        count,
    })
}

/// Reads the entry file and runs the complete startup validation: entry parse,
/// log resolution, manifest expansion and instance network validation.
pub fn validate_entry_file(
    config_path: &Path,
    pipe: &str,
    overrides: &LogOverrides,
) -> anyhow::Result<ValidatedEntry> {
    let text = std::fs::read_to_string(config_path)
        .with_context(|| format!("failed to read config file: {}", config_path.display()))?;
    let entry = parse_entry(&text, &config_path.display().to_string())?;
    let log = resolve_log_options(&entry, config_path, pipe, overrides)?;
    let instances = expand_instances(&entry, config_path)?;
    Ok(ValidatedEntry {
        entry,
        log,
        instances,
    })
}

fn default_log_file(pipe: &str) -> String {
    if pipe == DEFAULT_PIPE {
        DEFAULT_LOG_FILE.to_owned()
    } else {
        format!("talen-{pipe}.log")
    }
}

fn anchor_dir(config_path: &Path) -> PathBuf {
    match config_path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> anyhow::Result<EntryConfig> {
        parse_entry(text, "test.toml")
    }

    #[test]
    fn single_mode_without_logging_sections_matches_defaults() {
        let entry = parse(
            r#"
instance_name = "office"
network_identity = { network_name = "office" }
"#,
        )
        .unwrap();
        assert_eq!(entry.mode(), EntryMode::Single);
        assert!(entry.manifest_instances().is_none());

        let resolved = resolve_log_options(
            &entry,
            Path::new("dir/config.toml"),
            DEFAULT_PIPE,
            &LogOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.console, Some(LevelFilter::Info));
        assert_eq!(resolved.file, LevelFilter::Info);
        assert_eq!(resolved.dir, PathBuf::from("dir"));
        assert_eq!(resolved.file_name, "talen.log");
        assert_eq!(resolved.size_mb, DEFAULT_LOG_SIZE_MB);
        assert_eq!(resolved.count, DEFAULT_LOG_COUNT);
    }

    #[test]
    fn single_mode_logging_sections_are_parsed_and_strict() {
        let entry = parse(
            r#"
[console_logger]
level = "warn"

[file_logger]
level = "debug"
dir = "logs"
file = "node.log"
size_mb = 8
count = 3
"#,
        )
        .unwrap();
        let resolved = resolve_log_options(
            &entry,
            Path::new("dir/config.toml"),
            "node-a",
            &LogOverrides::default(),
        )
        .unwrap();
        assert_eq!(resolved.console, Some(LevelFilter::Warn));
        assert_eq!(resolved.file, LevelFilter::Debug);
        assert_eq!(resolved.dir, PathBuf::from("dir").join("logs"));
        assert_eq!(resolved.file_name, "node.log");
        assert_eq!(resolved.size_mb, 8);
        assert_eq!(resolved.count, 3);

        // Unknown keys inside a logging section are rejected.
        assert!(parse("[file_logger]\nlevel = \"info\"\nbogus = 1\n").is_err());
        // A non-table section gets the migration hint.
        let error = parse("file_logger = \"ignored\"\n").unwrap_err();
        assert!(error.to_string().contains("must be a table"), "{error:#}");
        // Invalid level / zero values are rejected with the section key named.
        let error = parse("[file_logger]\nlevel = \"loud\"\n").unwrap_err();
        assert!(
            error.to_string().contains("[file_logger].level"),
            "{error:#}"
        );
        assert!(parse("[file_logger]\nsize_mb = 0\n").is_err());
        assert!(parse("[file_logger]\ncount = 0\n").is_err());
        assert!(parse("[file_logger]\ndir = \"  \"\n").is_err());
        assert!(parse("[console_logger]\nlevel = 123\n").is_err());
    }

    #[test]
    fn mistyped_instances_key_gets_a_hint() {
        let error = parse("instances = [\"a.toml\"]\n").unwrap_err();
        assert!(error.to_string().contains("instance"), "{error:#}");
    }

    #[test]
    fn manifest_mode_is_strict_about_top_level_keys() {
        let entry =
            parse("instance = [\"a.toml\", \"b.toml\"]\n[console_logger]\nlevel = \"off\"\n")
                .unwrap();
        assert_eq!(entry.mode(), EntryMode::Manifest);
        assert_eq!(entry.manifest_instances().unwrap(), ["a.toml", "b.toml"]);

        let error = parse(
            "instance = [\"a.toml\"]\nipv4 = \"10.0.0.1/24\"\n[network_identity]\nnetwork_name = \"x\"\n",
        )
        .unwrap_err();
        assert!(error.to_string().contains("`ipv4`"), "{error:#}");
        assert!(error.to_string().contains("instance files"), "{error:#}");

        assert!(parse("instance = []\n").is_err());
        assert!(parse("instance = \"a.toml\"\n").is_err());
        assert!(parse("instance = [\"  \"]\n").is_err());
        assert!(parse("instance = [\"a.toml\"]\n[file_logger]\nlevel = \"loud\"\n").is_err());
    }

    #[test]
    fn cli_overrides_apply_field_by_field() {
        let entry = parse(
            r#"
[console_logger]
level = "warn"

[file_logger]
level = "error"
dir = "logs"
file = "from-file.log"
size_mb = 8
count = 3
"#,
        )
        .unwrap();
        let overrides = LogOverrides {
            console: None,
            file: Some(LevelFilter::Debug),
            dir: None,
            file_name: None,
            size_mb: Some(16),
            count: None,
        };
        let resolved =
            resolve_log_options(&entry, Path::new("dir/config.toml"), "node-a", &overrides)
                .unwrap();
        // Untouched fields still come from the file.
        assert_eq!(resolved.console, Some(LevelFilter::Warn));
        assert_eq!(resolved.dir, PathBuf::from("dir").join("logs"));
        assert_eq!(resolved.file_name, "from-file.log");
        assert_eq!(resolved.count, 3);
        // Overridden fields win.
        assert_eq!(resolved.file, LevelFilter::Debug);
        assert_eq!(resolved.size_mb, 16);
    }

    #[test]
    fn cli_dir_and_default_file_name_follow_their_anchors() {
        let entry = parse("instance_name = \"a\"\n").unwrap();
        let overrides = LogOverrides {
            dir: Some(PathBuf::from("relative-cli")),
            ..Default::default()
        };
        let resolved =
            resolve_log_options(&entry, Path::new("dir/config.toml"), "node-a", &overrides)
                .unwrap();
        // CLI --log-dir is passed through as-is (relative to cwd).
        assert_eq!(resolved.dir, PathBuf::from("relative-cli"));
        // Default file name follows the pipe.
        assert_eq!(resolved.file_name, "talen-node-a.log");
    }

    #[test]
    fn resolve_rejects_zero_values_from_cli() {
        let entry = parse("instance_name = \"a\"\n").unwrap();
        let overrides = LogOverrides {
            size_mb: Some(0),
            ..Default::default()
        };
        assert!(
            resolve_log_options(&entry, Path::new("config.toml"), DEFAULT_PIPE, &overrides)
                .is_err()
        );
        let overrides = LogOverrides {
            count: Some(0),
            ..Default::default()
        };
        assert!(
            resolve_log_options(&entry, Path::new("config.toml"), DEFAULT_PIPE, &overrides)
                .is_err()
        );
    }

    fn manifest_fixture(files: &[(&str, &str)]) -> (tempfile::TempDir, std::path::PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        for (name, body) in files {
            let path = dir.path().join(name);
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent).unwrap();
            }
            std::fs::write(path, body).unwrap();
        }
        let config_path = dir.path().join("config.toml");
        if !config_path.exists() {
            // Entry file only needs to exist for path canonicalization; tests
            // that care about its content overwrite it explicitly.
            std::fs::write(&config_path, "instance = [\"a.toml\"]\n").unwrap();
        }
        (dir, config_path)
    }

    fn instance_file(name: &str, extra: &str) -> String {
        format!(
            "instance_name = \"{name}\"\nipv4 = \"10.144.144.1/24\"\nlisteners = [\"tcp://0.0.0.0:11010\"]\n{extra}"
        )
    }

    #[test]
    fn single_mode_entry_is_read_once_and_keeps_its_cached_text() {
        let dir = tempfile::tempdir().unwrap();
        let config_path = dir.path().join("config.toml");
        std::fs::write(&config_path, "instance_name = \"office\"\n").unwrap();
        let text = std::fs::read_to_string(&config_path).unwrap();
        let entry = parse_entry(&text, &config_path.display().to_string()).unwrap();
        // Removing the file after parsing must not affect expansion: the single
        // instance is built from the already-read text.
        std::fs::remove_file(&config_path).unwrap();
        let loaded = expand_instances(&entry, &config_path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].instance_name, "office");
    }

    #[test]
    fn instance_relative_credential_file_is_anchored_to_its_instance_file() {
        let (dir, config_path) = manifest_fixture(&[
            (
                "a.toml",
                &instance_file("node-a", "credential_file = \"cred/a.json\"\n"),
            ),
            (
                "sub/b.toml",
                &instance_file("node-b", "credential_file = \"cred/b.json\"\n"),
            ),
        ]);
        let text = "instance = [\"a.toml\", \"sub/b.toml\"]\n";
        let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
        let loaded = expand_instances(&entry, &config_path).unwrap();
        assert_eq!(
            loaded[0].config.get_credential_file(),
            Some(dir.path().join("cred").join("a.json"))
        );
        assert_eq!(
            loaded[1].config.get_credential_file(),
            Some(dir.path().join("sub").join("cred").join("b.json"))
        );
    }

    #[test]
    fn manifest_expands_every_instance_with_unique_names() {
        let (dir, config_path) = manifest_fixture(&[
            ("a.toml", &instance_file("node-a", "")),
            ("sub/b.toml", &instance_file("node-b", "")),
        ]);
        let text = "instance = [\"a.toml\", \"sub/b.toml\"]\n";
        let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
        let loaded = expand_instances(&entry, &config_path).unwrap();
        assert_eq!(loaded.len(), 2);
        assert_eq!(loaded[0].instance_name, "node-a");
        assert_eq!(loaded[1].instance_name, "node-b");
        assert_eq!(loaded[0].path, dir.path().join("a.toml"));
        assert_eq!(loaded[1].path, dir.path().join("sub").join("b.toml"));
    }

    #[test]
    fn manifest_rejects_duplicate_paths_spelled_differently() {
        let (_dir, config_path) = manifest_fixture(&[("a.toml", &instance_file("node-a", ""))]);
        let text = "instance = [\"a.toml\", \"./a.toml\"]\n";
        let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
        let error = expand_instances(&entry, &config_path).unwrap_err();
        assert!(error.to_string().contains("duplicates"), "{error:#}");
    }

    #[test]
    fn manifest_rejects_self_reference_and_missing_files() {
        let (dir, config_path) = manifest_fixture(&[("a.toml", &instance_file("node-a", ""))]);
        std::fs::write(&config_path, "instance = [\"a.toml\", \"config.toml\"]\n").unwrap();
        let text = std::fs::read_to_string(&config_path).unwrap();
        let entry = parse_entry(&text, &config_path.display().to_string()).unwrap();
        let error = expand_instances(&entry, &config_path).unwrap_err();
        assert!(
            error.to_string().contains("entry config.toml itself"),
            "{error:#}"
        );

        std::fs::write(&config_path, "instance = [\"missing.toml\"]\n").unwrap();
        let text = std::fs::read_to_string(&config_path).unwrap();
        let entry = parse_entry(&text, &config_path.display().to_string()).unwrap();
        let error = expand_instances(&entry, &config_path).unwrap_err();
        let message = format!("{error:#}");
        assert!(message.contains("instance[0]"), "{message}");
        assert!(message.contains("missing.toml"), "{message}");
        assert!(
            message.contains(&dir.path().join("missing.toml").display().to_string()),
            "{message}"
        );
    }

    #[test]
    fn instance_files_reject_logging_sections_nested_manifest_and_bad_names() {
        let cases: [(&str, &str); 5] = [
            (
                "instance_name = \"node-a\"\n[console_logger]\nlevel = \"info\"\n",
                "`console_logger`",
            ),
            (
                "instance_name = \"node-a\"\n[file_logger]\nlevel = \"info\"\n",
                "`file_logger`",
            ),
            (
                "instance_name = \"node-a\"\ninstance = [\"x.toml\"]\n",
                "`instance`",
            ),
            ("ipv4 = \"10.0.0.1/24\"\n", "instance_name"),
            ("instance_name = \"  \"\n", "instance_name"),
        ];
        for (body, expected) in cases {
            let (dir, config_path) = manifest_fixture(&[("a.toml", body)]);
            std::fs::write(&config_path, "instance = [\"a.toml\"]\n").unwrap();
            let text = "instance = [\"a.toml\"]\n";
            let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
            let error = expand_instances(&entry, &config_path).unwrap_err();
            let message = format!("{error:#}");
            assert!(
                message.contains(expected),
                "expected {expected:?} in {message}"
            );
            drop(dir);
        }
    }

    #[test]
    fn manifest_rejects_duplicate_instance_names() {
        let (_dir, config_path) = manifest_fixture(&[
            ("a.toml", &instance_file("same", "")),
            ("b.toml", &instance_file("same", "")),
        ]);
        let text = "instance = [\"a.toml\", \"b.toml\"]\n";
        let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
        let error = expand_instances(&entry, &config_path).unwrap_err();
        assert!(error.to_string().contains("distinct name"), "{error:#}");
    }

    #[test]
    fn manifest_rejects_invalid_network_config_in_instance_file() {
        let (_dir, config_path) =
            manifest_fixture(&[("a.toml", "instance_name = \"node-a\"\nlisteners = 1\n")]);
        let text = "instance = [\"a.toml\"]\n";
        let entry = parse_entry(text, &config_path.display().to_string()).unwrap();
        let error = expand_instances(&entry, &config_path).unwrap_err();
        let message = format!("{error:#}");
        assert!(
            message.contains("network configuration is invalid"),
            "{message}"
        );
        assert!(message.contains("a.toml"), "{message}");
    }

    #[test]
    fn validate_entry_file_resolves_manifest_logging() {
        let (_dir, config_path) = manifest_fixture(&[("a.toml", &instance_file("node-a", ""))]);
        std::fs::write(
            &config_path,
            "instance = [\"a.toml\"]\n\n[console_logger]\nlevel = \"warn\"\n\n[file_logger]\nlevel = \"debug\"\ndir = \"logs\"\n",
        )
        .unwrap();
        let validated =
            validate_entry_file(&config_path, DEFAULT_PIPE, &LogOverrides::default()).unwrap();
        assert_eq!(validated.entry.mode(), EntryMode::Manifest);
        assert_eq!(validated.instances.len(), 1);
        assert_eq!(validated.log.console, Some(LevelFilter::Warn));
        assert_eq!(validated.log.file, LevelFilter::Debug);
        assert_eq!(
            validated.log.dir,
            config_path.parent().unwrap().join("logs")
        );
        assert_eq!(validated.log.file_name, "talen.log");
    }
}
