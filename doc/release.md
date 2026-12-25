# Release checklist

Source and release commands live in this repository, <https://github.com/lokeylabs/windows_app_attestation>.

1. On supported Windows hardware, run the tests and build the release example. Validate one signed enclave against a real verifier, including an expired or replayed challenge and a collector error.
2. Build generated API documentation with `dart doc`. Check package links from an unauthenticated browser.
3. From the package directory, run `flutter pub publish --dry-run`. Review the file list for secrets, signing material, private endpoints, and unrelated files.
4. Publish the prerelease with an authorized Google account. The package is published under the verified Lokey Labs publisher on pub.dev.
5. Install the exact prerelease from pub.dev in the Windows example and repeat the capability check.
6. Tag the release as `v<version>` and push the tag.

Keep application activation, backend deployment, and package publishing as independent operations.
