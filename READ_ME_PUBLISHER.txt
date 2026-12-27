SFF OWNER UPDATE PUBLISHER - DEVELOPER PC ONLY
============================================
1. Create a GitHub repository you control, using a public repo if you
   accept that the distributed app source ZIP is publicly downloadable.
   Create an updates/ folder on main. No customer data/settings go there.
   Feed example:
   https://raw.githubusercontent.com/YOUR_ACCOUNT/YOUR_REPO/main/updates/release.json
2. On YOUR Windows development PC, extract publisher tools and run PUBLISHER.cmd.
   Choose Create / export trusted channel, enter your actual feed URL, and save
   SFF_UPDATE_CHANNEL.json. The tool generates a 3072-bit RSA private signing key
   protected with Windows DPAPI CurrentUser in:
     %LOCALAPPDATA%\SFF Update Publisher\private-key.dpapi
   The file is tied to your Windows account and machine; keep it safe.
   NEVER upload or distribute it. Do not generate another key on customer PCs.
3. Install Owner V2.4 bootstrap once on each customer's server. Open SFF Auto
   Update, import channel JSON, verify the fingerprint with you, authorize and
   choose maintenance hour. This is one-time local customer consent.
4. For each future completed Owner web-app revision, run PUBLISHER.cmd on your
   PC > Sign new release ZIP. Select the full new Owner ZIP (provided by SFF),
   choose a strictly increasing build (1, 2, 3...) and version label.
   Output files: sff-owner-build-N.zip and signed release.json.
5. Upload the ZIP first, then release.json, to the same GitHub updates folder.
   Do not upload private-key.dpapi, publisher-state.json, settings, PIN files,
   database backups, or customer credentials. Server checks the signed feed.
6. Check on a pilot customer first; use Check now for immediate install, or
   let clients install during the local maintenance window. Owner briefly
   restarts and rolls back if the new app fails startup health/checksum.
   Keep earlier release files for diagnostics; clients reject replay/downgrade.
7. This workflow publishes only owner.py, security.py, pin_store.py and app
   icons. Changes to the installer, Windows service, new dependencies, database
   schema or permissions are not automatically deployed.
   Losing the publisher key or changing feed/key requires customer-approved
   channel reconfiguration; use a build greater than all existing builds.
TESTING: signature verification and rollback exercised with OpenSSL-generated
test keys. Actual Windows PowerShell publisher and live GitHub deployment still
require acceptance testing. No GitHub repository or live feed created for you.
