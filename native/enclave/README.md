## Report enclave prototype

The two sources implement the report entry point and a prototype image configuration.
Use the Microsoft VBS enclave development guide to build, import-bind, and sign
them with an appropriate Windows SDK and enclave toolchain. Add the plugin's
`windows/` directory to the enclave target's include path for the shared protocol
header. Ship only a properly signed image that your relying backend is configured
to trust.

A normal Windows Flutter plugin build does not build or sign this enclave. The
consumer supplies its own production image and compatible trusted report verifier.
