# TagWatch

Public-safe repository for tracking your Google Find My Device / Find Hub tracker using [`leonboe1/GoogleFindMyTools`](https://github.com/leonboe1/GoogleFindMyTools) with GitHub Codespaces (one-time browser sign-in) and GitHub Actions (unlimited free headless checks on public repositories).

> **Public-repo privacy guarantee:** By default, `scripts/track_tag.py` **never prints** tracker names, canonic IDs, GPS coordinates, semantic locations, or Google Maps links to stdout/stderr. All location output stays out of GitHub Actions logs.

## Quick Setup (100% via GitHub Codespaces)

Google requires a one-time interactive sign-in to generate `GoogleFindMyTools/Auth/secrets.json` with your session token and end-to-end encryption keys.

1. Open this repository on GitHub and click **Code → Codespaces → Create codespace on main**.
2. Wait for setup to finish — a **Chrome Desktop (noVNC)** tab will open on port `6080` (default password: `vscode`).
3. In the Codespace terminal, run:
   ```bash
   cd GoogleFindMyTools && DISPLAY=:1 python main.py
   ```
4. Sign into your Google account inside the **Chrome Desktop** tab and select your tag once so `GoogleFindMyTools/Auth/secrets.json` is saved with your cached keys.
5. Copy the full contents of `GoogleFindMyTools/Auth/secrets.json` into a **repository secret** named **`FINDMY_SECRETS_JSON`** (**Settings → Secrets and variables → Actions → Secrets**).
6. Stop and delete the Codespace. **Never commit `Auth/secrets.json` to Git.**

> If Google blocks sign-in from a Codespaces cloud IP, run steps 3–5 once on your own computer with Python 3 and Google Chrome installed instead.

## Private Location Storage (Required for Public Repos)

Because GitHub Actions logs on a public repository are world-readable, add these **repository secrets** (**Settings → Secrets and variables → Actions → Secrets**) so decrypted locations are saved privately instead of logged:

| Secret | Required | Description |
| --- | --- | --- |
| `FINDMY_SECRETS_JSON` | Yes | Full JSON contents of `GoogleFindMyTools/Auth/secrets.json` |
| `FINDMY_DEVICE_NAME` | Recommended | Tracker name substring to select (store as a **Secret**, not a Variable) |
| `FINDMY_CANONIC_ID` | Optional | Exact tracker canonic ID (overrides `FINDMY_DEVICE_NAME`) |
| `B2_KEY_ID` | For saving | Backblaze B2 application key ID |
| `B2_APPLICATION_KEY` | For saving | Backblaze B2 application key |
| `B2_BUCKET_ID` | For saving | Backblaze B2 bucket ID |
| `B2_BUCKET_NAME` | For saving | Backblaze B2 bucket name |
| `B2_TAGWATCH_OBJECT_KEY` | Optional | B2 object path (default: `tagwatch/latest.json`) |

## Checking Your Tag Location (GitHub Actions)

1. Go to **Actions → GoogleFindMyTools Tag Check**.
2. Click **Run workflow**.

The workflow writes `FINDMY_SECRETS_JSON` to a temporary file (`chmod 600`), runs `scripts/track_tag.py` with `FINDMY_PRINT_LOCATIONS=false`, saves the latest location and bounded history to your private Backblaze B2 file (`tagwatch/latest.json`), and deletes the temporary secrets file afterward.

To poll automatically every 15 minutes (free and unlimited on public repositories), uncomment the `schedule:` block in `.github/workflows/track-tag.yml`.

If `FINDMY_SECRETS_JSON` has not been set yet, the workflow skips cleanly without failing.

## Local Usage

```bash
cd GoogleFindMyTools
pip install -r requirements.txt
python main.py
```

Or run the headless script after `GoogleFindMyTools/Auth/secrets.json` exists (set `FINDMY_PRINT_LOCATIONS=true` locally to display coordinates in your terminal):

```bash
FINDMY_PRINT_LOCATIONS=true python scripts/track_tag.py
```

### Environment Variables for `scripts/track_tag.py`

| Variable | Description |
| --- | --- |
| `FINDMY_DEVICE_NAME` | Optional tracker name substring to select automatically |
| `FINDMY_CANONIC_ID` | Optional exact tracker canonic ID |
| `FINDMY_PRINT_LOCATIONS` | Set to `true` locally to print coordinates (always `false` in GitHub Actions) |
| `FINDMY_TIMEOUT_SECONDS` | Max seconds to wait for a location report (default: `45`) |
| `FINDMY_MAX_HISTORY` | Max historical reports retained in Backblaze B2 (default: `500`) |
| `FINDMY_SKIP_IF_UNCONFIGURED` | Set to `true` to exit `0` when `Auth/secrets.json` is missing |
| `B2_KEY_ID`, `B2_APPLICATION_KEY`, `B2_BUCKET_ID`, `B2_BUCKET_NAME` | Optional Backblaze B2 credentials for private storage |
| `B2_TAGWATCH_OBJECT_KEY` | Optional Backblaze B2 object key (default: `tagwatch/latest.json`) |
