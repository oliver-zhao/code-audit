# Dockerfile base images: what is checked

A `FROM` line decides most of what is in an image, and the scanner reads
only the Dockerfile, never the image. This note says which checks can be
made from the text alone, which need an image scanner, and what was built.

## From the text alone (built-in rules)

| Check | Rule | Kind | Why it is decidable |
|---|---|---|---|
| The tag is `latest` | `dockerfile-latest-tag` | finding, low | The line says so. |
| No tag and no digest | `dockerfile-untagged-base-image` | finding, low | The line says so (for names with a registry or namespace and well-known official images; a bare name can be an earlier build stage). |
| A tag without a digest (`node:22.11.0-alpine`) | `dockerfile-base-image-not-pinned` | **hotspot**, low | The line says so. A tag can be moved to other content, so the build is not reproducible and the image that was reviewed is not necessarily the one that is built. Almost every Dockerfile is written this way, which is why this is a hotspot and never counts toward the exit code. |
| The tag names a release that no longer gets security updates | `dockerfile-eol-base-image` | finding, medium | A fixed table of releases and their end-of-life dates, compared with the tag. |

Not reported: `FROM scratch`, a reference to an earlier build stage, a name
that contains a build argument (`FROM ${BASE}`), and for the digest rule an
image that is already reported for `latest`.

### The end-of-life table

`dockerfile-eol-base-image` knows these official images, also behind a
registry or namespace (`docker.io/library/node`,
`registry.example.com:5000/team/node`, `quay.io/centos/centos`: a mirror
of the image; the name has to be the last path segment, so
`myorg/debian-tools:11` is another image), and the .NET images of
`mcr.microsoft.com`. State of **7 December 2026**, taken from
[endoflife.date](https://endoflife.date); "end of life" is the end of the
free security updates of the project, not of a paid extended offer.

| Image | Reported tags |
|---|---|
| `ubuntu` | every release but 22.04, 24.04, 26.04 and 26.10 (20.04 ended 2025-05-31) |
| `debian` | 11 `bullseye` (2026-08-31) and older |
| `alpine` | 3.21 (2026-11-01) and older |
| `centos` | every tag but `stream9` and `stream10` |
| `node` | 20 (2026-04-30) and older, and 21, 23, 25 |
| `python` | 2.x and 3.10 (2026-10-01) and older |
| `php` | 8.1 (2025-12-31) and older |
| `golang` | 1.25 (2026-08-19) and older |
| `ruby` | 3.2 (2026-03-31) and older |
| `postgres` | 14 (2026-11-12) and older |
| `openjdk` | every tag: the image is deprecated and no longer updated |
| `mcr.microsoft.com/dotnet/{aspnet,runtime,runtime-deps,sdk}` | 9.0 (2026-11-10) and older |
| any image | a tag ending in a distribution that is on this list: `-jessie`, `-stretch`, `-buster`, `-bullseye`, `-trusty`, `-xenial`, `-bionic`, `-focal`, `-alpine3.21` and older |

The table is part of the rule file (`rules/iac/dockerfile.yml`) and is as old
as the release of code-audit you run. A release that reached its end of life
after that is not reported, and an image that is not on the list is never
reported: no finding from this rule does not mean the base image is
supported. The rule is updated with each release.

## Needs an image scanner (not built in)

| Question | Why the text cannot answer it | What to use |
|---|---|---|
| Which packages in the image have known vulnerabilities? | The package list is in the image layers, not in the Dockerfile. | `trivy image <name>` or another image scanner, on the built image or in the registry. |
| Is a digest the current, patched build of its tag? | That needs the registry. | An update bot (Renovate, Dependabot) that proposes the new digest. |
| Is an image that is not on the list above still supported? | Needs data per vendor. | The vendor's support page; `trivy image` reports the operating system's end of life. |
| What does a private base image (`registry.example.com/team/base`) contain? | Needs the image. | An image scanner with access to the registry. |

code-audit runs Trivy, when it is installed, on the files of the repository
(`trivy config` and `trivy fs`); it does not pull or scan images. Pulling an
image named by an audited repository would download and unpack content that
the repository chooses, which the scanner does not do (see
[security-model.md](security-model.md)). Scan images in the pipeline that
builds them.
