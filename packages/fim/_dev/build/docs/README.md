# File Integrity Monitoring Integration

This integration sends events when a file is changed (created, updated, or deleted) on disk. The events contain file metadata and hashes.

The integration is implemented for Linux, macOS (Darwin), and Windows.


| ⚠️ This integration should not be used to monitor paths on network file systems. |
| ---- |

## How it works

This integration uses features of the operating system to monitor file changes in realtime. When the integration starts it creates a subscription with the OS to receive notifications of changes to the specified files or directories. Upon receiving notification of a change the integration will read the file’s metadata and then compute a hash of the file’s contents.

At startup this integration will perform an initial scan of the configured files and directories to generate baseline data for the monitored paths and detect changes since the last time it was run. It uses locally persisted data in order to only send events for new or modified files.

## Compatibility

The operating system features that power this feature are as follows:
- **Linux** - inotify is used, and therefore the kernel must have inotify support. Inotify was initially merged into the 2.6.13 Linux kernel.
- **macOS (Darwin)** - Uses the FSEvents API, present since macOS 10.5. This API coalesces multiple changes to a file into a single event. Auditbeat translates this coalesced changes into a meaningful sequence of actions. However, in rare situations the reported events may have a different ordering than what actually happened.
- **Windows** - ReadDirectoryChangesW is used.

## Hash algorithms

The `hash_types` setting controls which hashes are computed for each file. If it is not set, the default depends on the Elastic Agent build: `sha1` for standard builds and `sha256` for FIPS builds. FIPS builds do not support the `md5`, `sha1` and `blake2b_*` hash types, and the input fails to start if one of them is configured.

Policies created before version 1.19.0 store `sha1` in the `hash_types` setting and keep it when the integration is upgraded. On FIPS builds, edit those policies and replace `sha1` with an approved algorithm such as `sha256`.

Hashes are reported in the `file.hash.<algorithm>` fields, so events collected after changing the algorithm have a different hash field from older events. Changing the algorithms of an existing policy also makes the integration report each monitored file once, with the `config_change` action.

## SELinux labels

On SELinux systems each file carries a label such as `system_u:object_r:bin_t:s0`. From version 2.0.0 the integration reports it as an object, in the `file.selinux.user`, `file.selinux.role`, `file.selinux.domain`, `file.selinux.level` and `file.selinux.category` fields. Earlier versions left the field undeclared, so Elasticsearch mapped it as a single keyword holding the whole label.

Install version 2.0.0 or later before upgrading Elastic Agent. This version accepts the label in either form: agents that send it already split, and agents that send it whole, which the integration splits for them. Upgrading in the other order loses data, because an agent that sends the split form to a policy on an earlier version of this integration has its events for labelled files rejected and dropped, with a `document_parsing_exception` naming `file.selinux`.

Changing the type of an existing field means documents indexed before the upgrade keep the old shape, so until the data stream's older backing indices age out a search spans both. Queries written with the query DSL, and aggregations, still run across the two, but each shape answers only to its own field names: `file.selinux` matches only the documents indexed before the upgrade, and the `file.selinux.*` subfields only those indexed after it. To cover both, name each of them, for example in the `should` clauses of a `bool` query. An `exists` query on `file.selinux` matches either shape. Kibana reports `file.selinux` as a conflicting field, and ES|QL cannot read it at all, returning null for documents of either shape; it offers a cast to `keyword` and then rejects it.

The label is split into at most five parts, so a level that carries categories, such as `s0:c12,c34`, becomes `level: s0` and `category: c12,c34`. This matches how the `auditd` and `auditd_manager` integrations split the contexts they report. If you split the label yourself with `rename` and `dissect` processors to work around the old behaviour, remove them when you upgrade: they now move the object rather than a string, which leaves `file.selinux.*` empty.

A label the integration cannot split is kept whole in `file.selinux_label`, and `error.message` says why it could not be split. The rest of the event is indexed as usual.

{{ event "event" }}

{{ fields "event" }}
