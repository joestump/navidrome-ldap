> [!IMPORTANT]
> This is a soft fork of Navidrome that adds LDAP support. It is based on [this previously closed PR](https://github.com/navidrome/navidrome/pull/590).
> Based on the thread in the original PR, it is unlikely this would be accepted upstream, but I wanted to use LLDAP with Navidrome so here we are. 

> [!WARNING]
> **Notice of AI/LLM usage in code.** While I am a reasonably competent Go programmer, I do not have the time nor desire to dig into this codebase deeply.
> As such, I use [Claude Code](https://claude.com/claude-code) to handle the heavy lifting — including rebasing this fork against upstream Navidrome. I review all code prior to merging into the main branch.
> The features added by this fork live in the following commits:
> - [LDAP authentication support](https://github.com/joestump/navidrome-ldap/commit/95c2c4254e3d9678c352ee3c6bb145d2b93f6ad1)
> - [Per-device app passwords for Subsonic API](https://github.com/joestump/navidrome-ldap/commit/53ae7818aeee47281c3b9d059b739dacbef4175e)

<a href="https://www.navidrome.org"><img src="resources/logo-192x192.png" alt="Navidrome logo" title="navidrome" align="right" height="60px" /></a>

# Navidrome Music Server &nbsp;[![Tweet](https://img.shields.io/twitter/url/http/shields.io.svg?style=social)](https://twitter.com/intent/tweet?text=Tired%20of%20paying%20for%20music%20subscriptions%2C%20and%20not%20finding%20what%20you%20really%20like%3F%20Roll%20your%20own%20streaming%20service%21&url=https://navidrome.org&via=navidrome)

[![Last Release](https://img.shields.io/github/v/release/navidrome/navidrome?logo=github&label=latest&style=flat-square)](https://github.com/navidrome/navidrome/releases)
[![Build](https://img.shields.io/github/actions/workflow/status/navidrome/navidrome/pipeline.yml?branch=master&logo=github&style=flat-square)](https://nightly.link/navidrome/navidrome/workflows/pipeline/master)
[![Downloads](https://img.shields.io/github/downloads/navidrome/navidrome/total?logo=github&style=flat-square)](https://github.com/navidrome/navidrome/releases/latest)
[![Docker Pulls](https://img.shields.io/endpoint?url=https%3A%2F%2Fwww.navidrome.org%2Fbadges%2Fcontainer-downloads.json&logo=docker&label=pulls&style=flat-square)](https://hub.docker.com/r/navidrome/navidrome)
[![Dev Chat](https://img.shields.io/discord/671335427726114836?logo=discord&label=discord&style=flat-square)](https://discord.gg/xh7j7yF)
[![Subreddit](https://img.shields.io/reddit/subreddit-subscribers/navidrome?logo=reddit&label=/r/navidrome&style=flat-square)](https://www.reddit.com/r/navidrome/)
[![Contributor Covenant](https://img.shields.io/badge/Contributor%20Covenant-v2.0-ff69b4.svg?style=flat-square)](CODE_OF_CONDUCT.md)
[![Gurubase](https://img.shields.io/badge/Gurubase-Ask%20Navidrome%20Guru-006BFF?style=flat-square)](https://gurubase.io/g/navidrome)

Navidrome is an open source web-based music collection server and streamer. It gives you freedom to listen to your
music collection from any browser or mobile device. It's like your personal Spotify!


**Note**: The `master` branch may be in an unstable or even broken state during development. 
Please use [releases](https://github.com/navidrome/navidrome/releases) instead of 
the `master` branch in order to get a stable set of binaries.

## [Check out our Live Demo!](https://www.navidrome.org/demo/)

__Any feedback is welcome!__ If you find a bug, please file a [GitHub issue](https://github.com/navidrome/navidrome/issues/new/choose). 
If you need/want a new feature or think of any way to improve Navidrome, please share it in 
[Discussions](https://github.com/navidrome/navidrome/discussions/categories/ideas) or join the discussion in our 
[Subreddit](https://www.reddit.com/r/navidrome/).

__Want to contribute code or a [theme](https://www.navidrome.org/docs/developers/creating-themes)?__ Please discuss it with us first. We only accept pull requests for approved issues, 
as the [Contribution Guide](CONTRIBUTING.md#agree-on-the-change-before-implementation) explains. You can also help with 
[translations](https://www.navidrome.org/docs/developers/translations/) and 
[documentation](https://github.com/navidrome/website), or join the chat in our 
[Discord server](https://discord.gg/xh7j7yF). 

## Installation

See instructions on the [project's website](https://www.navidrome.org/docs/installation/)

## Cloud Hosting

Several cloud hosting providers partner with us to offer [officially supported, cloud-hosted solutions](https://www.navidrome.org/docs/installation/managed). If you sign up with any of these providers, a share of the revenue funds the development of Navidrome at no additional cost for you.

<a href="https://www.pikapods.com/pods?run=navidrome"><img src="resources/hosting/pikapods.svg" alt="Run on PikaPods" width="200" height="40"></a>
<br>
<a href="https://zenith.hosting/host/navidrome?ref=navidrome"><img src="resources/hosting/zenith.svg" alt="Deploy with Zenith" width="200" height="40"></a>
<br>
<a href="https://store.elfhosted.com/product/navidrome/"><img src="resources/hosting/elfhosted.svg" alt="Deploy on ElfHosted" width="200" height="40"></a>






## Features
 
 - Handles very **large music collections**
 - Streams virtually **any audio format** available
 - Reads and uses all your beautifully curated **metadata**
 - Great support for **compilations** (Various Artists albums) and **box sets** (multi-disc albums)
 - **Multi-user**, each user has their own play counts, playlists, favourites, etc...
 - **LDAP** support allows users to authenticate against LDAP servers for SSO
 - Very **low resource usage**
 - **Multi-platform**, runs on macOS, Linux and Windows. **Docker** images are also provided
 - Ready to use binaries for all major platforms, including **Raspberry Pi**
 - Automatically **monitors your library** for changes, importing new files and reloading new metadata 
 - Supports **lyrics** from sidecar .ttml, .yaml/.yml Lyricsfile, .elrc, .lrc, .srt, .txt files and embedded TTML, Enhanced LRC, LRC, SRT, and plain-text tags (via `lyricspriority`)
 - **Themeable**, modern and responsive **Web interface** based on [Material UI](https://material-ui.com)
 - **Compatible** with all Subsonic/Madsonic/Airsonic [clients](https://www.navidrome.org/docs/overview/#apps)
 - **Transcoding** on the fly. Can be set per user/player. **Opus encoding is supported**
 - Translated to **various languages**

## LDAP Support

> [!WARNING]
> LDAP support is currently unofficial and NOT supported by the Navidrome team. Please use at your own risk.

Navidrome supports LDAP authentication, allowing you to integrate with your existing directory services. When a user logs in via LDAP, their account is automatically created in Navidrome if it doesn't exist and is marked as LDAP-backed (`auth_type='ldap'`).

LDAP-backed users do **not** have their directory password persisted in Navidrome's database. The web UI authenticates each login against the directory; for Subsonic-API clients (Tempus, Feishin, etc.) the user must generate one or more **app passwords** from the user-edit page and paste those into their client. App passwords are per-device, revocable, and independent of the directory password — so you can revoke a stolen client without rotating your LDAP password, and rotating your LDAP password doesn't break working clients.

### Upgrading from earlier versions

If you ran an earlier version of `navidrome-ldap` that persisted the directory password to the user table:

- On their next **web login** post-upgrade, each LDAP user is migrated automatically: `auth_type` is set to `ldap` and any persisted password is cleared.
- Until that first login, existing Subsonic clients continue to authenticate with the persisted password (as before).
- After migration, Subsonic clients must use an app password. Each user can generate one from their user-edit page (Settings → App Passwords).
- The migration is one-way per user. Operators who want to flush all persisted passwords up front can have each user log in once, or run a database command to mark all users as LDAP and clear passwords manually.

### Liveness check

When `ND_LDAP_LIVENESSSCHEDULE` is set, Navidrome runs a recurring sweep that reconciles every LDAP-backed user against the directory. If a user has been removed from the directory (or matches the optional `ND_LDAP_DISABLEDFILTER` clause), the sweep revokes all of that user's app passwords. Combined with PR #11's empty stored password, this is the lockout mechanism for LDAP-managed accounts: revoking the app passwords removes the only credential they had for the Subsonic API, and they can no longer log in to the web UI either (LDAP rejects them, and there is no local password to fall back on).

The sweep is fail-safe: if the directory is unreachable or the service-account bind fails, the run is aborted without revoking anything. Per-user search errors log a warning and skip just that user.

The interval is the lockout window operators are accepting — pick something that matches the urgency of your offboarding policy. The default is disabled (no sweep).

### Admin role from LDAP

When `ND_LDAP_ADMINGROUP` (or the more flexible `ND_LDAP_ADMINFILTER`) is set, Navidrome treats the directory as the source of truth for admin membership. On every LDAP login *and* on every liveness-check tick, the user's admin status is recomputed: members of the configured group become admins, non-members are demoted. A failed admin lookup never demotes — the previous value is preserved so a transient directory hiccup can't lock the operator out.

> [!IMPORTANT]
> Add your existing Navidrome admin to the configured admin group **before** enabling this feature, otherwise the next login will demote them.

> [!WARNING]
> **Demotion does not revoke library access.** Upstream Navidrome auto-grants every library to a user when they're saved with `IsAdmin == true`, but there is no symmetric revoke when admin is removed. After a demotion (whether at login or on a liveness tick), the user keeps their `user_library` rows and therefore retains access to every library the admin shortcut had silently materialized for them. The fork does not auto-clean these rows because they have no provenance metadata — operator-assigned grants and admin-auto-grants are indistinguishable, and a blanket reset would destroy explicit assignments.
>
> When you remove a user from the LDAP admin group (or expect a sweep tick to do it), review their library access manually in the user-edit screen and prune any rows the user shouldn't keep.

### Docker Container

To use LDAP features, you must use [the fork's Docker image](https://github.com/joestump/navidrome-ldap/pkgs/container/navidrome-ldap):

`ghcr.io/joestump/navidrome-ldap:develop`

### Configuration

You can configure LDAP using the following environment variables:

| Variable | Description | Example |
|----------|-------------|---------|
| `ND_LDAP_HOST` | The LDAP server URL | `ldap://localhost:389` |
| `ND_LDAP_BINDDN` | The DN used to bind for searching users | `cn=admin,dc=example,dc=org` |
| `ND_LDAP_BINDPASSWORD` | The password for the Bind DN | `admin_password` |
| `ND_LDAP_BASE` | The base DN for user search | `ou=users,dc=example,dc=org` |
| `ND_LDAP_SEARCHFILTER` | The filter to search for users. `%s` is replaced by the username | `(uid=%s)` |
| `ND_LDAP_NAME` | The LDAP attribute to map to the user's full name | `cn` |
| `ND_LDAP_MAIL` | The LDAP attribute to map to the user's email | `mail` |
| `ND_LDAP_LIVENESSSCHEDULE` | How often the liveness sweep runs. Accepts a duration (`5m`, `1h`) or a full crontab. Empty disables the sweep. | `15m` |
| `ND_LDAP_DISABLEDFILTER` | Optional LDAP filter ANDed with `SearchFilter` to flag disabled entries. The filter applies to the user's own attributes — it does not take a `%s`. | `(loginShell=/sbin/nologin)` |
| `ND_LDAP_ADMINGROUP` | DN of an LDAP group whose members should be Navidrome admins. When set, IsAdmin is recomputed against the directory on every login + liveness sweep. | `cn=nd-admins,ou=groups,dc=example,dc=org` |
| `ND_LDAP_ADMINFILTER` | Alternative to `AdminGroup` for directories that don't expose `memberOf`. MUST contain `%s` for the username. | `(&(memberOf=cn=nd-admins,...)(uid=%s))` |

## Translations

Navidrome uses [POEditor](https://poeditor.com/) for translations, and we are always looking 
for [more contributors](https://www.navidrome.org/docs/developers/translations/)

<a href="https://poeditor.com/"> 
<img height="32" src="https://github.com/user-attachments/assets/c19b1d2b-01e1-4682-a007-12356c42147c">
</a>

## Documentation
All documentation can be found in the project's website: https://www.navidrome.org/docs. 
Here are some useful direct links:

- [Overview](https://www.navidrome.org/docs/overview/)
- [Installation](https://www.navidrome.org/docs/installation/)
  - [Docker](https://www.navidrome.org/docs/installation/docker/)
  - [Binaries](https://www.navidrome.org/docs/installation/pre-built-binaries/)
  - [Build from source](https://www.navidrome.org/docs/installation/build-from-source/)
- [Development](https://www.navidrome.org/docs/developers/)
- [Subsonic API Compatibility](https://www.navidrome.org/docs/developers/subsonic-api/)

## Screenshots

<p align="left">
    <img height="550" src="https://raw.githubusercontent.com/navidrome/navidrome/master/.github/screenshots/ss-mobile-login.png">
    <img height="550" src="https://raw.githubusercontent.com/navidrome/navidrome/master/.github/screenshots/ss-mobile-player.png">
    <img height="550" src="https://raw.githubusercontent.com/navidrome/navidrome/master/.github/screenshots/ss-mobile-album-view.png">
    <img width="550" src="https://raw.githubusercontent.com/navidrome/navidrome/master/.github/screenshots/ss-desktop-player.png">
</p>
