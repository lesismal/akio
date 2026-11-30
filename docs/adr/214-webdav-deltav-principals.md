# ADR-214: WebDAV: all of RFC 3253, principal resources, SEARCH's query schema

English | [简体中文](214-webdav-deltav-principals.zh-CN.md)

Status: accepted (2026-12-01). Does what ADR-213 left out.

## Context

ADR-213 left out:
- principal resources;
- RFC 3744's `principal-match` and `acl-principal-prop-set` reports;
- RFC 3253 beyond its core: workspaces, baselines, labels, merge, versioned collections, and the
  other features;
- SEARCH's query schema discovery;
- `LOCK` with `Depth: 1`.

## Decision

**`LOCK` with `Depth: 1` stays refused (400).** RFC 4918 section 9.10.3 says values other than
0 and infinity "MUST NOT be used" with LOCK. Supporting it would break the standard.

**A versioning namespace.** The resources RFC 3253 adds live under `<prefix>/.webdav/`; see
`res.rs` for the layout:
- `history/` holds version histories (`history/<h>`) and their versions (`history/<h>/<n>`).
- `working/<w>` holds working resources.
- `activity/<name>` holds activities.
- `vcc/<id>` holds version-controlled configurations.
- `baseline/<id>/<n>` holds baselines, with their baseline collections at `.../tree/`.

A version's URL is now `history/<h>/<n>`. `<file>?version=N` still reads version N of a file's
history. The file system's `/.webdav` is not listed and not reachable. Every resource reports
`DAV:supported-method-set`, `DAV:supported-live-property-set` and `DAV:supported-report-set`.

**The versioning model** (`version.rs`).
- Histories have ids and belong to no path. A version-controlled resource (VCR) points at one,
  with its checked-in version, its checked-out base, a merge set and an activity.
- A version has predecessors, so versions form a tree, plus labels, an activity, and, for a
  collection's version, its bindings (member name → history).
- Working resources, workspaces, activities and configurations with their baselines are kept
  beside the histories.
- Deleting a VCR keeps its history; `DELETE` on the history removes it once nothing uses it.
- The whole model is saved by `persist` (new records in the state file).

**RFC 3253's features**, all advertised in `DAV:`:
- **version-control, checkout-in-place** (ADR-213), plus:
  - `DAV:expand-property`, generic over every href-valued property;
  - `<D:keep-checked-out/>` on CHECKIN;
  - `predecessor-set` from the version tree.
- **version-history**:
  - history resources with `DAV:version-set` and `DAV:root-version`;
  - `DAV:version-history` on VCRs and versions;
  - `REPORT DAV:locate-by-history`;
  - `DELETE` of a history, refused (409) while a VCR or working resource uses it.
- **workspace**:
  - `MKWORKSPACE`;
  - `DAV:workspace` and `DAV:workspace-checkout-set`;
  - `VERSION-CONTROL` with a version in its body, which makes a VCR at an unmapped URL that
    shares that version's history. Only one VCR per history may be in a workspace
    (`DAV:one-version-controlled-resource-per-history-per-workspace`).
- **update**: `UPDATE` to a version, by href or label. The VCR must be checked in, and the
  version must be in its history.
- **label**:
  - `LABEL` (add, set, remove) on a version or a VCR's checked-in version, with the RFC's
    preconditions (`must-be-new-label`, `label-must-exist`);
  - `DAV:label-name-set`;
  - the `Label` header on GET, HEAD, PROPFIND, CHECKOUT, UPDATE and LABEL.
- **working-resource**:
  - `CHECKOUT` of a version, or of a VCR with `<D:apply-to-version/>` or a `Label`, makes a
    working resource (201 and a `Location`);
  - a working resource takes `PUT` and `PROPPATCH`;
  - its `CHECKIN` makes a version from its base and goes away; `UNCHECKOUT` or `DELETE` drops
    it.
- **merge**: `MERGE` with versions, activities or baselines as sources, into a VCR or every VCR
  under a collection.
  - A descendant of the target's version updates it.
  - An ancestor of it leaves it as it is.
  - A diverged version checks the target out with the version in `DAV:merge-set`; the next
    CHECKIN gets both predecessors. `<D:no-checkout/>` refuses this case instead
    (`DAV:checkout-not-allowed`).
  - Contents are never merged by the server: `DAV:auto-merge-set` is always empty.
- **baseline**:
  - `BASELINE-CONTROL` on a collection makes a version-controlled configuration and baseline 1.
    With a baseline in the body, it first populates the collection from that baseline.
  - The configuration's `CHECKOUT` then `CHECKIN` records a baseline: every VCR's checked-in
    version under the root.
  - Each baseline has a read-only baseline collection serving its versions.
  - `UPDATE` of the root to a baseline restores the recorded versions and recreates missing
    VCRs; members not in the baseline are left alone.
  - `REPORT DAV:compare-baseline` lists `added-version`, `deleted-version` and
    `changed-version`.
  - Properties: `DAV:version-controlled-configuration`, `DAV:baseline-collection` and
    `DAV:baseline-controlled-collection`.
- **activity**:
  - `MKACTIVITY` under `.webdav/activity/`;
  - `<D:activity-set>` on CHECKOUT, recorded on the version CHECKIN makes;
  - `DAV:activity-version-set` and `DAV:activity-checkout-set`;
  - `MERGE` from an activity, which takes its latest version in each history.
- **version-controlled-collection**: `VERSION-CONTROL` on a collection. Its versions record the
  version-controlled members (`DAV:version-controlled-binding-set`); plain members are not
  recorded. `UPDATE` to a collection version unbinds the version-controlled members it lacks
  and recreates those it has, at their history's latest version. `UNCHECKOUT` does the same for
  the checked-out version.
- **OPTIONS** with a `DAV:options` body answers `DAV:version-history-collection-set`,
  `DAV:workspace-collection-set` and `DAV:activity-collection-set`.

Reads in the versioning namespace need `DAV:read` on the root, and changes there need
`DAV:write-content` on the root. A `?version=N` read needs `DAV:read` on the file.

**Principal resources** (RFC 3744 section 2), at `<principals>/<name>`.
- `WebDav::directory(Directory)` names users and groups. `Directory::user(name, display)` adds
  a user and `group(name, display, members)` a group; a member is a user or another group.
  The requester is a principal too.
- Principals answer PROPFIND, GET and REPORT. Their properties are `DAV:principal`
  (resourcetype), `displayname`, `principal-URL`, `alternate-URI-set`, `group-member-set` and
  `group-membership`.
- `Principal::Group(name)` ACEs match members, through nested groups too. An ACE's `DAV:href`
  to a group parses as one.
- Reports:
  - `DAV:acl-principal-prop-set` (needs `read-acl`);
  - `DAV:principal-match`: `DAV:self` on the principal collection, and
    `DAV:principal-property` with `DAV:owner` on a collection;
  - `DAV:principal-property-search`: substring matches ignoring case, all conditions or
    `test="anyof"`;
  - `DAV:principal-search-property-set`.

**SEARCH's query schema** (RFC 5323 section 4). A `DAV:query-schema-discovery` request for
`DAV:basicsearch` answers 207 with a `DAV:basicsearchschema`: the properties (XML Schema types,
searchable, selectable, sortable, caseless), `any-other-property`, and each operator with its
operands. Another grammar answers 422.

**SEARCH's region** is now the scopes the query names, not the whole tree.

## Consequences

- A DeltaV client can use workspaces, activities, baselines, labels and merges against akio.
- Behaviour changes from ADR-213:
  - versions are at `/.webdav/history/<h>/<n>`, not `?version=N`;
  - a deleted VCR's history stays;
  - collections can be put under version control;
  - the `DAV` header lists every class.
- Not done:
  - fork control (`DAV:checkout-fork`, `DAV:checkin-fork`, which the RFC lets a server leave
    out);
  - subactivities;
  - merging contents;
  - versioned dead properties (properties belong to the resource, not its versions);
  - `MKWORKSPACE` with a baseline body.

## Verification

- Unit tests (43): the version tree, labels, working resources, the histories VCRs share,
  baselines and workspaces, in memory and on disk; groups in ACL evaluation and principal
  parsing; the versioning namespace's paths; a state file round trip of the whole model.
- `tests/deltav.rs` (9), over real HTTP/1.1 connections:
  - histories and `expand-property`, `locate-by-history`, and deleting a history;
  - labels and the `Label` header, with UPDATE by label and by href and their preconditions;
  - working resources, a diverged MERGE with its merge set and two-predecessor CHECKIN, a
    descendant MERGE, `apply-to-version`, and `keep-checked-out`;
  - workspaces with a shared history, activities through checkout, checkin and MERGE, and the
    `DAV:options` body;
  - baselines: configuration checkin, `compare-baseline`, the baseline collection, UPDATE to a
    baseline, and BASELINE-CONTROL from a baseline;
  - versioned collections: bindings, unbinding and rebinding;
  - principals and groups with group ACEs, principal-property-search, principal-match
    (`self` and owner), and acl-principal-prop-set;
  - the query schema;
  - the versioning model across a restart.
- The 29 integration tests of ADR-212 and ADR-213 pass; versions now have their own URLs.
