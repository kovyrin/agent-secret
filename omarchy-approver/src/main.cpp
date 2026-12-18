// agent-secret-approver asks the person at the desktop whether one
// agent-secret request may go ahead. agent-secret writes the request as JSON
// to stdin. Approval is the line "approved <request_id>" on stdout followed by
// exit status 0; anything else, including a crash or a bare exit 0, is a denial.
// Exit status 1 means denied or expired, 2 a request it could not read.

#include <QFile>
#include <QGuiApplication>
#include <QIcon>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QTimer>
#include <QUrl>
#include <cstdio>

#include "request.h"
#include "theme.h"
#include "translator.h"

int main(int argc, char *argv[]) {
    const bool healthCheck = argc == 2 && QByteArrayView(argv[1]) == "--check-health";
    if (healthCheck) {
        qputenv("QT_QPA_PLATFORM", "offscreen");
        qputenv("QT_QUICK_BACKEND", "software");
    }

    // Requests are small; refusing anything larger keeps a runaway writer
    // from holding the dialog open.
    QFile input;
    if (!healthCheck && !input.open(stdin, QIODevice::ReadOnly)) {
        std::fputs("agent-secret-approver: cannot read the request\n", stderr);
        return 2;
    }
    const QByteArray json = healthCheck ? QByteArrayLiteral(R"({
        "operation":"exec", "request_id":"health", "expires_at":"2000-01-01T00:00:00Z",
        "command":["true"], "resolved_executable":"/usr/bin/true", "cwd":"/",
        "reason":"Health check", "resources":[{"alias":"TEST", "ref":"synthetic"}]
    })") : input.read(1 << 20);

    QGuiApplication app(argc, argv);
    // Closing the window answers through Request::deny; Qt's own quit on the
    // last window must never end the dialog with status 0.
    app.setQuitOnLastWindowClosed(false);
    app.setApplicationName("agent-secret-approver");
    app.setDesktopFileName("agent-secret-approver");
    app.setWindowIcon(QIcon(":/agent-secret-approver.svg"));
    QQuickStyle::setStyle("Material");

    Translator translator;
    app.installTranslator(&translator);

    QString error;
    Request *request = Request::parse(json, &error, &app);
    if (!request) {
        std::fprintf(stderr, "agent-secret-approver: %s\n", qPrintable(error));
        return 2;
    }
    bool approved = false;
    QObject::connect(request, &Request::decided, &app, [&approved](bool yes) {
        approved = yes;
        QCoreApplication::exit(yes ? 0 : 1);
    });

    Theme theme;
    QQmlApplicationEngine engine;
    QObject::connect(&translator, &Translator::changed, &engine, &QQmlEngine::retranslate);
    engine.rootContext()->setContextProperty("translator", &translator);
    engine.rootContext()->setContextProperty("theme", &theme);
    engine.rootContext()->setContextProperty("request", request);
    if (healthCheck)
        engine.setInitialProperties({{"visible", false}});
    engine.load(QUrl("qrc:/Main.qml"));
    if (engine.rootObjects().isEmpty())
        return 2;
    if (healthCheck)
        return 0; // Never enter the approval event loop or emit a decision.

    // `omarchy agent look app` draws the window offscreen and saves it.
    if (const QString shot = qEnvironmentVariable("OMARCHY_LOOK_SCREENSHOT"); !shot.isEmpty()) {
        QTimer::singleShot(1200, &app, [&engine, shot] {
            if (auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().constFirst()))
                window->grabWindow().save(shot);
            QCoreApplication::exit(1);
        });
    }
    app.exec();
    if (!approved)
        return 1;
    std::printf("approved %s\n", qPrintable(request->requestID()));
    std::fflush(stdout);
    return 0;
}
