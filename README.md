# CBOMkit-theia

[![Build](https://github.com/cbomkit/cbomkit-theia/actions/workflows/build.yml/badge.svg)](https://github.com/cbomkit/cbomkit-theia/actions/workflows/build.yml)
[![Apache License 2.0](https://img.shields.io/github/license/cbomkit/cbomkit-theia)](LICENSE)

> [!IMPORTANT]
> **Development is moving to the [unified CBOMkit CLI](https://github.com/cbomkit/cbomkit/tree/3.x).** Please [open new issues in `cbomkit/cbomkit`](https://github.com/cbomkit/cbomkit/issues/new) and target its `3.x` branch for [new pull requests](https://github.com/cbomkit/cbomkit/blob/3.x/CONTRIBUTING.md).
>
> The `cbomkit` command brings source code, directory, and container image scans together. All three use the same [cryptographic asset model and mapper](https://github.com/cbomkit/sonar-cryptography/tree/2.0.0/mapper) from Sonar Cryptography and the same CycloneDX writer. This keeps algorithm names and relationships consistent across reports and lets us fix mapping issues in one place.
>
> [Try the CLI beta](https://github.com/cbomkit/cbomkit/tree/3.x#installation) or see the [Theia migration guide](https://github.com/cbomkit/cbomkit/blob/3.x/docs/migration.md#from-cbomkit-theia). If you rely on `--bom` or `java.security` checks, keep using Theia for those workflows during the beta.

CBOMkit-theia scans local directories and container images for cryptographic assets. It creates or enriches a Cryptography Bill of Materials (CBOM) in CycloneDX JSON. [About CycloneDX CBOMs](https://cyclonedx.org/capabilities/cbom/)

To enrich a source code CBOM from the [Sonar Cryptography Plugin](https://github.com/cbomkit/sonar-cryptography), pass it to Theia with [`--bom`](#enrich-an-existing-cbom).

## Features

- Discover X.509 certificates, cryptographic keys, and secrets in files.
- Extract configured TLS versions and cipher suites from OpenSSL configuration files.
- Check algorithms in an existing CBOM against Java security settings.
- Scan local Docker images, Docker and OCI archives, OCI image directories, images from registries, and Singularity image files.

## Getting started

### Build from source

Install Go 1.26.8 or newer as declared in [go.mod](go.mod).

```sh
git clone https://github.com/cbomkit/cbomkit-theia.git
cd cbomkit-theia
go build -o cbomkit-theia .
./cbomkit-theia dir ./testdata/certificate/dir > cbom.json
```

The example scans a bundled certificate fixture and saves the resulting CBOM to `cbom.json`.

### Run with Docker

From the repository root, mount the same fixture directory read-only and scan it with the published image. [GitHub Container Registry package](https://github.com/cbomkit/cbomkit-theia/pkgs/container/cbomkit-theia)

```sh
docker run --rm \
  --mount "type=bind,source=$PWD/testdata/certificate/dir,target=/scan,readonly" \
  ghcr.io/cbomkit/cbomkit-theia:latest dir /scan > cbom.json
```

To build the container image locally, run `docker build -t cbomkit-theia .` from the repository root and use `cbomkit-theia` as the image name.

## Usage

### Scan a directory or image

```sh
./cbomkit-theia dir ./my-project > directory.cbom.json
./cbomkit-theia image nginx:alpine > image.cbom.json
```

New CBOMs use CycloneDX 1.7 by default. Use `--spec-version 1.6` or `--spec-version 1.7` with either command to select the version.

Directory scans need only the CLI. To scan images from a local Docker daemon, make sure the daemon is reachable. The CLI honors `DOCKER_HOST` and can also use the active Docker context. To specify a socket when `DOCKER_HOST` is unset, pass `--docker_host` or set `docker_host` in the YAML configuration.

### Enrich an existing CBOM

```sh
./cbomkit-theia dir ./my-project --bom input.cbom.json > enriched.cbom.json
```

Both commands write CycloneDX JSON to standard output. `--bom` accepts CycloneDX 1.6 and 1.7 JSON and retains the input BOM's specification version. If you also pass `--spec-version`, it must match the input version. Use a different output file because the shell opens it before Theia reads the input.

Run `./cbomkit-theia dir --help` or `./cbomkit-theia image --help` for the full list of options.

## Configuration

The first scan creates `$HOME/.cbomkit-theia/config.yaml` if it is missing. Use `--config path/to/config.yaml` to select a different file.

### Plugins

All registered plugins are selected by default. The Java security plugin runs only when you provide a BOM.

| Plugin | What it does |
| --- | --- |
| `certificates` | Finds X.509 certificates and records their signature algorithms and public keys. |
| `secrets` | Detects secrets and keys using Gitleaks rules and project-specific rules. |
| `opensslconf` | Adds TLS protocol versions and cipher suites from OpenSSL configuration, and in CycloneDX 1.7 the configured key-exchange groups on the suites they apply to (`cipherSuites[].tlsGroups`). |
| `javasecurity` | Checks algorithms in the supplied CBOM against the JDK's `java.security` restrictions. |

Set `plugins` in the YAML file to save a selection. Use `--plugins` or `-p` to override that selection for a single run.

```sh
./cbomkit-theia dir ./my-project --plugins certificates,secrets
```

### Ignore files and directories

The scanner combines ignore patterns from the following sources.

- A `.cbomkitignore` file in the root of a directory scan, with one pattern per line. Lines beginning with `#` are comments.
- The `ignore` list in the YAML configuration. This also applies to image scans.
- The `--ignore` flag, which adds patterns for the current scan of a directory or image.

For example, add the following to `.cbomkitignore` to skip the root `testdata` directory, any `node_modules` directory, and temporary files at any depth.

```gitignore
testdata/
**/node_modules/
*.tmp
```

The same patterns work as YAML values or as a comma-separated flag.

```yaml
ignore:
  - testdata/
  - "**/node_modules/"
  - "*.tmp"
```

```sh
./cbomkit-theia dir ./my-project --ignore 'testdata/,**/node_modules/,*.tmp'
```

Patterns use [doublestar](https://github.com/bmatcuk/doublestar) glob syntax.

| Pattern | What it matches |
| --- | --- |
| `*.tmp` | Matching filenames at any depth. |
| `/local.key` | The file named `local.key` at the scan root. A leading `./` also anchors a filename. |
| `vendor/` or `vendor/**` | The root `vendor` directory and all its contents. |
| `**/vendor/` | Any `vendor` directory and all its contents. |
| `src/*/gen/` | Each `gen` directory one level below `src/` and all its contents. |
| `docs/*` | Direct children of the root `docs` directory. Nested directories are still traversed. |
| `**` or `/**` | All files and directories under the scan root. |

A slash anywhere in a pattern anchors it to the scan root. Use `**/` to match across directory levels. Escape literal glob characters with a backslash, for example `pages/\[id\]/`. Invalid patterns are logged and match nothing.

Ignore rules match the paths seen during the scan. Directory scans skip symlinked directories. Image scans follow them and report files under the link path. For example, add `lib/` to ignore files reached through `/lib` when it links to `/usr/lib`.

## Development

From the repository root, build all packages and run the checks.

```sh
go build ./...
go test ./...
go vet ./...
```

To add a detector, implement the `Plugin` interface and register the constructor in `GetAllPluginConstructors`. [Plugin interface](scanner/plugins/plugin.go) · [Scanner registration](scanner/scanner.go)

## Contributing

For new work, check the [CLI issues in `cbomkit/cbomkit`](https://github.com/cbomkit/cbomkit/issues?q=is%3Aissue+is%3Aopen+label%3A3.x) and follow the [CBOMkit contribution guidelines](https://github.com/cbomkit/cbomkit/blob/3.x/CONTRIBUTING.md). Please target `3.x` when opening a pull request.

For changes specific to Theia, see the [Theia contribution guidelines](CONTRIBUTING.md) and [code of conduct](CODE_OF_CONDUCT.md).

## Security

Scan trusted inputs and review generated CBOMs and logs before sharing them. Scan output can expose file contents or sensitive findings. Report vulnerabilities privately using the [security policy](SECURITY.md).

## License

IBM Research contributed CBOMkit-theia to the Post-Quantum Cryptography Alliance (PQCA) as part of CBOMkit. The project is licensed under the [Apache License 2.0](LICENSE).

Third-party Go modules keep their own licenses. CI checks them against an allow list with [go-licenses](https://github.com/google/go-licenses), and the container image includes their license files under `/licenses`.
