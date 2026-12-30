# Field names

The names of the fields that more than one command shows, in text, in a
table and in JSON. A field gets one row; a command that shows it uses
the row's names. The last column lists the spellings the tree also
carries for the same field, which a change copies nowhere and a change
to that command brings in line.

The keepalive body (`util/keepalive.c`, `reference/formats/keepalive.rst`)
is a wire format the backend parses, sized for one OTLP log record: its
string schema `shirudo.keepalive/1` and short keys (`cond`, `flags`,
`mask`, `verdict`) stay as they are. Its spellings are listed in the
last column, never aligned with the names here.

- [upatches](#upatches)
- [Certificates and keys](#certificates-and-keys)
- [Measurement](#measurement)
- [Packages](#packages)
- [Results](#results)
- [Build](#build)

## upatches

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Name of the upatch | `Name:` | NAME | `name` | `upatch info`, `upatch list`, `upatch get`, `status` | |
| Name under the signature | `Name:` under `Signed sections:` | | `signed_name` | `upatch info` | |
| Load or unload | `Type:` | TYPE | `type`, `load` or `unload` | `upatch info`, `upatch list` | |
| Payload kind | `Payload type:` | KIND, as TYPE is taken | `payload_type`, `bpf` or `java` | `upatch info`, `upatch list` | |
| Payload digest | `Payload sha256:` | PAYLOAD | `payload_sha256` | `upatch info`, `upatch get`, `upatch list` | |
| Payload an unload names | `Unload payload:` | | `unload_payload_sha256` | `upatch info` | |
| Base a config upatch goes into | `Config base:`, under `Signed sections:` in `upatch info` | | `config_base` | `upatch info`, `upatch get` | |
| Outer map of that base | `Config map:`, under `Signed sections:` in `upatch info` | | `config_map` | `upatch info`, `upatch get` | |
| Key of the config's slot in it | `Config key:`, under `Signed sections:` in `upatch info` | | `config_key` | `upatch info`, `upatch get` | |
| Whether its maps are shown sealed alone | `Confidential:`, `yes`, under `Signed sections:`, left out of any other upatch | | `confidential` | `upatch info` | |
| Whether its programs only observe | `Observes only:`, `yes`, under `Signed sections:`, left out of any other upatch | | `observes_only` | `upatch info` | |
| Path of the file | `Path:` | | `path` | `upatch info`, `keys` | |
| Version of the container format | `Format version:` | | `format_version` | `upatch info` | |
| Verifier log size the writer set | `Log buffer size:` | | `log_buffer_size` | `upatch info` | `log_buf_sz` in the header, as the format names it |
| Size of the file | `File size:` | | `file_size` | `upatch info` | |
| Whether it is loaded | `Loaded:` | LOADED | `loaded` | `upatch list` | |
| Whether it is archived | `Archived:` | ARCHIVED | `archived` | `upatch list` | |
| Where a program attaches | `Location:` | LOCATION | `location` | `upatch get`, `status` | |
| Runs the kernel skipped | `Missed runs:` | MISSED | `missed_runs` | `upatch get`, `status` | |
| Kernel program ID | `Program ID:` | PROGRAM ID | `program_id` | `upatch get` | |
| Upatches left for the next tree sync | `Deferred to the next tree sync:` | | `deferred`, with `name` and `payload_sha256` | `status`, the `init` record | `deferred:` before a name in `--expect` |
| When a upatch was loaded | `Loaded at:` | | `loaded_at` | `upatch get`, `status` | |
| Time since the load | `Age:` | AGE | `age_sec`, seconds | `upatch get`, `status` | |
| upatch a map belongs to | `upatch:` | UPATCH | `upatch` | `upatch map`, `upatch info` | |
| Name of a map | `Map:` | MAP | `name` in a map object | `upatch map`, `upatch get` | |
| Capacity of a map | `Max entries:` | MAX ENTRIES | `max_entries` | `upatch map` | |
| Entries a read returned | `Entries read:` | | `n_entries` | `upatch map` | |
| CPUs of a per-CPU map | `CPUs:` | | `n_cpus` | `upatch map` | |

## Certificates and keys

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| SHA-256 of the certificate's SPKI | `Fingerprint:` | FINGERPRINT | `fingerprint` | `keys`, `status`, `bpm key fingerprint`, `bpm key list`, `keys vouch`, `keys revoke` | `spki_sha256_fingerprint` in the package format |
| SHA-256 of the certificate's DER | | | `cert_sha256` | `keys`, `status`, `init`, `keys revoke`, eventlog | |
| Subject | `Subject:` | | `subject`, as `CN=shirudo, O=example` | `keys`, `status` | |
| Whether the certificate signs itself | `Self-signed:` | | `self_signed` | `keys` | |
| Issuer | `Issuer:` | | `issuer` | `keys` | |
| Key algorithm | `Algorithm:` | | `algorithm` | `keys`, `status` | |
| Start of validity | `Not before:` | | `not_before`, as `YYYY-MM-DDThh:mm:ssZ` in UTC | `keys`, `status` | the date alone in a `status` certificate line |
| Revoked certificates of the trusted set | `<n> revoked` in its heading | | `certs_revoked` | `keys`, `status` | |
| Unvouched certificates of the trusted set | `<n> unvouched` in its heading | | `certs_unvouched` | `keys`, `status` | |
| Keyring serial | `Serial:` | | `serial` | `keys`, `status` | |
| Serial `init` froze | `Frozen serial:` | | `frozen_serial` | `keys`, `status` | |
| Whether the live keyring is the one `init` froze | `(matches)`, `(swapped)` after the frozen serial | | `serial_matches` | `keys`, `status` | |
| What a trusted certificate may sign | `scope`, a member's line under its fingerprint | | `scope`, `null` without a `.scope` file, else `upatch`, `upatch_denied`, `vouch`, `tree` | `keys`, `status` | |
| Key in a keyring | `Serial:`, `Description:` | SERIAL, TYPE, FROZEN, DESCRIPTION | `serial`, `type`, `frozen`, `description` | `keys`, `status` | `key_serial`, `key_description` in the certificates of `status` |

## Measurement

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Digest of the enrolled set | `Set digest:` | | `set_digest` | `attest predict`, `init`, `status` eventlog | `set_sha256` in the keepalive |
| Value of the measurement register | `Chain:` | | `chain` | `status`, `--expect-chain` | `tpm.chain_after` in the operation report, `register.value` in evidence, `register %s` in messages |
| Register after `init` | `Register at boot:` | | `register_at_boot` | `attest predict` | |
| Digest of an event | `Digest:` | DIGEST | `digest` | `status` eventlog | |
| What an event is about | | NAME | `upatch.name`, `tree.id`, `key.fingerprint` | `status` eventlog | |
| Name of the register's NV index | `NV name:` | | `nv_name` | `status`, `attest predict` | |
| Root hash of the active config | `Root hash:` | | `root_hash` | `image status`, `status` | `config_root` in the keepalive |
| Root the next boot selects | `Next boot root hash:` | | `next_boot_root_hash` | `image status`, `status` | |
| Whether an activation waits for the next boot | `Activation pending:` | | `activation_pending` | `image status`, `status` | |
| Time of this boot's init | `Initialized:` | | `initialized` | `status` | |
| Attestation key's TPM name | `AK name:` | | `ak_name` | `status`, attest evidence | `node` of a tree publication, which `--node` takes |
| upatch tree state | `Tree ID:`, `Generation:`, `Last seq:`, `Projection root:` | | `tree_id`, `generation`, `last_seq`, `projection_root` | `status` | |
| TPM resets so far | `Reset count:` | | `reset_count` | `image status`, `status` | |

## Packages

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Package name | `Name:` | NAME | `name` | `bpm list` | |
| Package version | `Version:` | VERSION | `version` | `bpm list` | |
| Where it came from | `Source:` | SOURCE | `source` | `bpm list` | |
| Manifest digest of a package | | | `manifest_digest` | `bpm tree show`, `bpm import`, `bpm index list`, the signed index | the options `--package-digest` and `--base-digest` take it |
| Leave of a upatch tree, recorded or found by a dry run | `Leaving:` | | `leaving`, with `tree_id`, `last_seq` and `to` | `status`, the `bpm tree sync` report | |
| Whether the tree service assigned a tree | | | `assigned` | the `bpm tree sync` report | `status`, `assigned` or `unassigned`, in the service's answer |
| Digest of a package archive | | | `package_digest` | `bpm import`, `bpm index list`, the signed index | |
| Fingerprint of the certificate a repository index verified against | | | `index_fingerprint` | `bpm index list` | |
| Time a repository index was written | | | `generated_at` | `bpm index list`, the signed index | |
| Fingerprint of the key that built a package | | | `signer_fingerprint` | `bpm index list`, the signed index | |
| Fingerprint of the publisher a package came from | | | `publisher_fingerprint` | `bpm import` | |
| Attach points the signed metadata names | | | `attach`, of `kind`, `target`, `path`, `offset`, `symbols` and `device_classes` | `bpm import` | |
| Serializers the signed metadata names | | | `serializers`, of `map` | `bpm import` | |
| Whether a upatch runs a test-run program at load | | | `test_run` | `bpm import` | |
| Whether a upatch binds shirudo's pinned policy maps | | | `policy_maps` | `bpm import` | |
| BPF helpers the programs of a upatch call | | | `helpers` | `bpm import` | |
| kfuncs the programs of a upatch call | | | `kfuncs` | `bpm import` | |
| Member of a package that holds a load or its unload directive | | | `load_artifact`, `unload_artifact` | `bpm import`, the Beefile's `[upatches.tree]` | |

## Results

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Outcome of a check | `OK`, `FAIL`, `NOTE` marks | | `result`, `ok`, `fail` or `note` | `attest verify`, `attest challenge`, `init --check-only` | |
| Outcome of the whole run | `Verdict:`, `OK` or `FAIL` | | `verdict`, `ok` or `fail` | `attest verify`, `attest challenge`, `init --check-only` | |
| Checks that passed and that failed, a note among the passed | | | `passed`, `failed` | `attest verify`, `attest challenge`, `init --check-only` | |
| Path a challenge was written to | `Challenge:` | | `challenge` | `attest challenge` | |
| Credential a challenge carries, in hex | `Credential:` | | `credential` | `attest challenge` | the value `attest verify --expect-credential` takes |
| Verdict on the host | `Status:` | | `status` | `status` | `verdict` in the keepalive |
| State of a condition | | STATUS | `status`, `OK`, `WARN` or `ALERT` | `status` | |
| Outcome of an operation | | | `result`, `ok` or `failed` | `--report` of `upatch load`, `unload`, `reconcile`, `bpm tree sync` | |
| Format version | | | `schema` | every JSON document | the string `shirudo.keepalive/1` in the keepalive |

## Build

| Field | Label | Column | JSON key | Shown by | Also spelled |
|---|---|---|---|---|---|
| Version string of the binary | `Version:` | | `version` | `version` | `bpm_version` in a package's build environment |
| Name of the release | `Release name:` | | `release_name` | `version` | |
| Version ID of the build | `Version ID:` | | `version_id` | `version`, `status` | |
