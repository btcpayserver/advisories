# BTCPay Security Advisories

BTCPay Server publishes public security advisories here as a static site, an RSS feed, and a JSON feed for the Security Switch plugin. Keep embargoed reports in the private GitHub security advisory process until disclosure.

## Public URLs

| Endpoint | Purpose |
| --- | --- |
| [Advisories](https://btcpayserver.github.io/advisories/) | List of published advisories |
| `/advisories/<id>/` | Stable link for each advisory |
| [RSS feed](https://btcpayserver.github.io/advisories/rss.xml) | RSS 2.0 subscription |
| [JSON feed](https://btcpayserver.github.io/advisories/advisories.json) | The default advisory feed for Security Switch |

Security Switch fetches the JSON feed directly over HTTPS. The feed URL must serve the JSON without a redirect.

## Publish an advisory

Edit the root `advisories.json` and submit a pull request. Use the same ID when correcting an advisory and set `updatedAt`. To withdraw an advisory, remove it in a reviewed commit that records the reason. An explicit public withdrawal archive can preserve the old link and announcement when that becomes necessary.

| Field | Meaning |
| --- | --- |
| `id` | Stable letters, digits and hyphens. Unique across both arrays, ignoring case. |
| `identifier` | `BTCPayServer` for core, or the exact plugin manifest identifier. |
| `affectedVersions` | A version condition against that target. |
| `dependencies` | Required in a conditional advisory. A nonempty array of native plugin dependency objects with `identifier` and optional `condition`. |
| `fixedVersion` | Optional known fixed version of the target. It must be outside the affected range. |
| `severity` | `low`, `medium`, `high` or `critical`. |
| `title`, `publishedAt` | Public title and UTC publication time in `YYYY-MM-DDTHH:mm:ssZ` format. |
| `summary`, `url`, `updatedAt` | Optional public text, HTTPS disclosure link, and UTC revision time. |

Direct advisories cover affected core versions and standalone plugin vulnerabilities. Put them in `advisories`. When a plugin is unsafe only in a specific environment, put the advisory in `conditionalAdvisories`. The target's installed version and every dependency condition must match. Security Switch takes action on the target plugin. Keeping conditional entries in their own array prevents older readers from applying them without the dependency checks.

Use a plugin's manifest identifier for each dependency, or `BTCPayServer` to constrain the running core version. An omitted, null, or blank `condition` matches any installed version. An entire condition of `!` matches when the dependency is absent. Inside a compound condition, `!` is a false operand. The publisher accepts case-insensitive native `dependencies`, `identifier`, and `condition` keys and rejects duplicate spellings in the same object. Convert legacy `requires` objects to `dependencies` before publishing.

Use numeric two- to four-part versions with `>=`, `<=`, `>`, `<`, `==`, `!=`, `^`, or `~`. Join clauses with `&&` and alternatives with `||`. Empty clauses are rejected. The validator pads omitted components with zero so `1.2.3` equals `1.2.3.0`. Security Switch requires an update to be newer than the installed version and chooses actions using the server admin’s policy. Entries contain no commands or update URLs.

Use `examples/advisories.json` to review fictional core, plugin, and conditional plugin advisories. The conditional example combines a plugin version range, a core version range, and an absent plugin. The production build reads only the root `advisories.json`. The checked-in JSON is capped at 1 MiB, and the workflow publishes its exact bytes.

## Rebuild and preview the Pages output

Use Node.js 24.12 or newer. Node runs the TypeScript directly using built-in modules.

```sh
node --test build.test.mts
node build.mts
node build.mts --source examples/advisories.json --output preview
node preview.mts --directory preview --port 8000
```

Open `http://127.0.0.1:8000/`. Use a new or empty destination directory for each build so a removed advisory cannot leave a stale generated page. The sample and production outputs each contain `index.html`, `rss.xml` and `advisories.json` at the output root.

## GitHub Pages setup

In the public repository, select **Settings → Pages → Source → GitHub Actions**. Protect `main` with a required successful build and maintainer review, including workflow changes. Restrict the `github-pages` environment to `main`.

Pull requests validate the JSON and exercise the example build without publishing. Every push to `main` builds the static site. The deployment job publishes the built Pages artifact while the commit is still the tip of `main`. This prevents an older queued run or rerun from restoring a previous advisory snapshot. After the first deployment, verify direct HTTPS responses at all three top-level endpoints and compare the JSON bytes with the published source.

The public feed uses HTTPS and the organization-controlled repository and Pages deployment as its authority. [GitHub Pages custom workflow documentation](https://docs.github.com/en/pages/getting-started-with-github-pages/using-custom-workflows-with-github-pages) · [RSS 2.0 specification](https://www.rssboard.org/rss-specification)
