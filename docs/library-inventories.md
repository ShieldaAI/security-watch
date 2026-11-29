# Library lists

The quickest inventory is the one generated from your lockfiles with `security-watch sbom` or `init --project` ([guide](sbom.md)). This page covers library lists written by hand.

Runtime requirement: Node **24.10.0 or newer**. PyPI final-release range evaluation uses a conservative PEP 440 subset; unsupported forms remain unknown (see [configuration](configuration.md#python-version-range-coverage)).

The supported ecosystems are npm, PyPI, Packagist, Go, Maven, crates.io, RubyGems, NuGet, Hex, Pub, Hackage and SwiftURL. Common language names such as `python`, `php` and `rust` are accepted as aliases. Run `security-watch ecosystems` for the canonical names.

## Write a list

Start from a file with one library per line:

```text
npm:express
python:requests
python:urllib3==2.2.3
php:symfony/http-foundation@6.4.0
maven:org.apache.logging.log4j:log4j-core
```

Add a note after `#` to say where a library is used; it appears in every alert about that library:

```text
npm:express@4.21.2        # checkout API, repository acme/checkout, file package.json
python:requests==2.32.3   # billing worker, services/billing/requirements.txt
```

A line that starts with `#` is still an ordinary comment. When the same library is listed twice with different notes, both notes are kept. Systems and products accept a `note:` field in the inventory file. Notes stay on your machine and in your notifications; they are never sent to advisory sources or AI models. See [notes](configuration.md#notes-telling-readers-where-to-look).

These are examples, not version recommendations. Use the registry's published package spelling, especially for NuGet. npm names are lower case and case-sensitive: `npm:Lodash` is kept but matches nothing published as `lodash`, and `doctor` lists it under `name_notices`. Omit a version you have not verified; do not substitute `latest`, a version constraint or a guessed release.

## Create a monitor from a list

```sh
security-watch normalize-libraries --input ./libraries.txt
security-watch init --directory ./watch --yes --libraries ./libraries.txt
```

For a list containing only one ecosystem, use names without prefixes and add `--ecosystem php` or another supported alias. `init --libraries` creates one application inventory and enables OSV. It cannot be combined with `--systems`. Structured library matching needs no AI or model credentials. For a library-only monitor, disable news sources; see the [library configuration](../examples/library-watch.example.yaml), [grouped inventory](../examples/libraries.example.yaml) and [mixed library list](../examples/libraries.example.txt).

To include official release and security news, add `--vendor-feeds nodejs,python,php` during setup or set `sources.vendor_feeds` in the configuration. These adapters extract bounded article text from fixed vendor hosts. A release announcement or database publication date alone does not establish a new vulnerability.

## What is matched

`affected` means the declared package and installed version match supported advisory evidence. npm and the documented PyPI final-release subset support version-range exclusion; other ecosystems use exact positive OSV query results or explicitly listed affected versions. A missing version or empty search establishes neither affectedness nor safety. Lockfiles describe dependencies; you still need to verify what is deployed and reachable. The [coverage table](how-it-works.md#coverage) lists what is matched for each kind of inventory item.
