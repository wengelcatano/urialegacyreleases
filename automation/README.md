# Uria Legacy automatic publication
Public release infrastructure only: compiled package staging, validated catalog generation,
and GitHub-hosted signing/publishing. No plugin source or private key is included in Git.

The repository owner must perform the one-time Windows signing-key migration. It stores an
RSA key as an encrypted Actions secret and switches the existing launcher trust pin only
after authenticating the new signed catalog. A backup of the original key pin and cache is
retained. Do not run the old local publisher after migration.

Developer workflow:
1. Build and test the Windows VST3 privately; create an incremented ULPK for the same ID/bundle.
2. Stage the gzip-compressed ULPK at `staged/<id>-<version>.ulpk.gz`.
3. Submit `publish/request.json` with schema, repository, latest catalog sequence, and each
   staged path, original uncompressed size and SHA-256. Use a new commit to main.
4. GitHub Actions verifies existing asset digests, the old signed catalog, new ULPK integrity,
   safe paths, stable identities and version progression. It signs and publishes the next
   immutable-in-practice release catalog as a single draft-then-published release.
5. Check the workflow and latest release before reporting success. Users run Check updates.

Do not delete old releases or change published artifacts; a signed catalog may still refer to
them. Never run this publisher for pull requests or fork events. Keep repository write access
restricted to the owner and the explicitly authorized development integration. An Actions
secret can be accessed by a workflow that has been authorized to run in this repository;
protect changes to workflow files.
