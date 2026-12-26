import 'package:flutter/widgets.dart';
import 'package:http/http.dart' as http;

import 'app_check_integration.dart';
import 'demo_config.dart';

const Color _background = Color(0xFF102231);
const Color _foreground = Color(0xFFE6EDF3);
const Color _accent = Color(0xFF4C9AFF);
const Color _warning = Color(0xFFFFB74D);
const Color _ok = Color(0xFF66BB6A);
const TextStyle _text = TextStyle(color: _foreground, fontSize: 14);

void main() {
  WidgetsFlutterBinding.ensureInitialized();
  runApp(const ExampleApp());
}

/// Example app that walks through the Windows App Check integration.
class ExampleApp extends StatelessWidget {
  const ExampleApp({super.key, this.integration});

  /// Optional integration override for widget tests.
  final AppCheckIntegration? integration;

  @override
  Widget build(BuildContext context) {
    return WidgetsApp(
      color: _background,
      title: 'Windows App Attestation example',
      debugShowCheckedModeBanner: false,
      pageRouteBuilder: <T>(RouteSettings settings, WidgetBuilder builder) =>
          PageRouteBuilder<T>(
            settings: settings,
            pageBuilder: (context, _, _) => builder(context),
          ),
      home: ExampleHomePage(integration: integration),
    );
  }
}

/// Shows the demo configuration and runs the integration on demand.
class ExampleHomePage extends StatefulWidget {
  const ExampleHomePage({super.key, this.integration});

  final AppCheckIntegration? integration;

  @override
  State<ExampleHomePage> createState() => _ExampleHomePageState();
}

class _ExampleHomePageState extends State<ExampleHomePage> {
  late final http.Client _httpClient = http.Client();
  late final AppCheckIntegration _integration =
      widget.integration ?? AppCheckIntegration(httpClient: _httpClient);
  List<DemoLogEntry> _log = const [];
  bool _running = false;

  @override
  void dispose() {
    _httpClient.close();
    super.dispose();
  }

  Future<void> _run() async {
    setState(() => _running = true);
    final log = await _integration.run();
    if (!mounted) return;
    setState(() {
      _log = log;
      _running = false;
    });
  }

  @override
  Widget build(BuildContext context) {
    final environment = demoEnvironment;
    final kind = providerFor(environment);
    final placeholders = placeholderSettings(provider: kind);
    final rows = <(String, String)>[
      ('APP_CHECK_ENV', environment.name),
      (
        'Provider',
        kind == DemoProviderKind.debugToken
            ? 'debug token (dev/staging)'
            : 'enclave report (production)',
      ),
      ('Monitoring mode', demoMonitoringMode ? 'on' : 'off'),
      ('BACKEND_BASE_URL', demoBackendBaseUrl),
      ('Protected function', demoProtectedFunctionEndpoint.toString()),
      ('BACKEND_PUBLISHABLE_KEY', maskForDisplay(demoPublishableKey)),
      ('FIREBASE_APP_ID', demoFirebaseAppId),
      ('FIREBASE_PROJECT_ID', demoFirebaseProjectId),
      if (kind == DemoProviderKind.debugToken)
        ('APP_CHECK_DEBUG_TOKEN', maskForDisplay(demoDebugToken)),
      if (kind == DemoProviderKind.enclaveReport) ...[
        ('Challenge endpoint', demoChallengeEndpoint.toString()),
        ('Verify endpoint', demoVerifyEndpoint.toString()),
        ('ENCLAVE_PATH', demoEnclavePath),
      ],
    ];

    return ColoredBox(
      color: _background,
      child: SafeArea(
        child: ListView(
          padding: const EdgeInsets.all(16),
          children: [
            const Text(
              'Windows App Attestation example',
              style: TextStyle(
                color: _foreground,
                fontSize: 22,
                fontWeight: FontWeight.bold,
              ),
            ),
            const SizedBox(height: 12),
            Text(
              placeholders.isEmpty
                  ? 'Configuration loaded from --dart-define values.'
                  : 'Using fake placeholder values. Replace them with '
                        '--dart-define (see example/lib/demo_config.dart).',
              key: const Key('config-status'),
              style: _text.copyWith(fontSize: 16, color: _accent),
            ),
            const SizedBox(height: 12),
            for (final (label, value) in rows)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 2),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    SizedBox(
                      width: 220,
                      child: Text(
                        label,
                        style: _text.copyWith(fontWeight: FontWeight.bold),
                      ),
                    ),
                    Expanded(child: Text(value, style: _text)),
                  ],
                ),
              ),
            const SizedBox(height: 16),
            Align(
              alignment: Alignment.centerLeft,
              child: GestureDetector(
                key: const Key('run-integration'),
                onTap: _running ? null : _run,
                child: DecoratedBox(
                  decoration: BoxDecoration(
                    color: _accent,
                    borderRadius: BorderRadius.circular(6),
                  ),
                  child: Padding(
                    padding: const EdgeInsets.symmetric(
                      horizontal: 16,
                      vertical: 10,
                    ),
                    child: Text(
                      _running ? 'Running…' : 'Run integration',
                      style: _text.copyWith(
                        color: _background,
                        fontWeight: FontWeight.bold,
                      ),
                    ),
                  ),
                ),
              ),
            ),
            const SizedBox(height: 16),
            for (final entry in _log)
              Padding(
                padding: const EdgeInsets.symmetric(vertical: 4),
                child: Row(
                  crossAxisAlignment: CrossAxisAlignment.start,
                  children: [
                    Text(
                      entry.isProblem ? '⚠ ' : '✓ ',
                      style: _text.copyWith(
                        color: entry.isProblem ? _warning : _ok,
                      ),
                    ),
                    SizedBox(
                      width: 130,
                      child: Text(
                        entry.step,
                        style: _text.copyWith(fontWeight: FontWeight.bold),
                      ),
                    ),
                    Expanded(child: Text(entry.message, style: _text)),
                  ],
                ),
              ),
          ],
        ),
      ),
    );
  }
}
