#include <QDir>
#include <QFile>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocalServer>
#include <QLocalSocket>
#include <QProcess>
#include <QQmlApplicationEngine>
#include <QQmlContext>
#include <QQuickItem>
#include <QQuickStyle>
#include <QQuickWindow>
#include <QRegularExpression>
#include <QTemporaryDir>
#include <QtTest>

#include "request.h"
#include "theme.h"
#include <QSignalSpy>
#include "translator.h"

namespace {

bool write(const QString &path, const QByteArray &contents) {
    QFile file(path);
    return file.open(QIODevice::WriteOnly) && file.write(contents) == contents.size();
}

int lines(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? file.readAll().count('\n') : 0;
}

// The window's item with this objectName. What a Repeater, ListView or Loader
// makes isn't a QObject child of the window, so findChild never finds it; walk
// the items instead. Popups aren't items: find those with findChild.
QQuickItem *item(QQuickItem *from, const QString &name) {
    for (auto *child : from->childItems()) {
        if (child->objectName() == name)
            return child;
        if (auto *found = item(child, name))
            return found;
    }
    return nullptr;
}

// A hyprctl that answers with response.json beside it and counts its calls.
QString fakeHyprctl(const QString &directory) {
    const QString command = directory + "/hyprctl";
    write(command, "#!/bin/bash\necho >> '" + directory.toUtf8() + "/calls'\ncat '" + directory.toUtf8()
                       + "/response.json'\n");
    QFile::setPermissions(command, QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner);
    return command;
}

QJsonObject readCatalog(const QString &path) {
    QFile file(path);
    return file.open(QIODevice::ReadOnly) ? QJsonDocument::fromJson(file.readAll()).object() : QJsonObject();
}

// The placeholders in a text, sorted: %1 to %99, and the count (%n, %Ln).
QStringList placeholders(const QString &text) {
    static const QRegularExpression placeholder("%L?(?:[1-9][0-9]?|n)");
    QStringList found;
    for (auto it = placeholder.globalMatch(text); it.hasNext();)
        found << it.next().captured();
    found.sort();
    return found;
}

// Every text the sources hand to qsTr() or tr(), and whether a call passes it
// a count. It walks the code a token at a time, so a string never hides a
// comment or the other way round, C++'s adjacent literals join, and QML's
// single quotes count. A text that isn't a literal can't be in a catalog.
QMap<QString, bool> translatables(const QString &folder, QStringList *problems) {
    QMap<QString, bool> found;
    for (const QFileInfo &info : QDir(folder).entryInfoList({"*.qml", "*.js", "*.cpp", "*.h"}, QDir::Files)) {
        QFile file(info.filePath());
        if (!file.open(QIODevice::ReadOnly))
            continue;
        const QString code = QString::fromUtf8(file.readAll());
        qsizetype i = 0;
        auto literal = [&](QString *text) {
            const QChar quote = code[i++];
            for (; i < code.size() && code[i] != quote; ++i) {
                if (code[i] == '\\' && i + 1 < code.size()) {
                    const QChar escaped = code[++i];
                    const int digits = escaped == 'u' ? 4 : escaped == 'x' ? 2 : 0;
                    bool hex = false;
                    const ushort unit = code.mid(i + 1, digits).toUShort(&hex, 16);
                    if (digits && hex) {
                        *text += QChar(unit);
                        i += digits;
                    } else {
                        *text += escaped == 'n' ? QChar('\n') : escaped == 't' ? QChar('\t') : escaped;
                    }
                } else {
                    *text += code[i];
                }
            }
            ++i;
        };
        auto skipSpace = [&] {
            while (i < code.size() && code[i].isSpace())
                ++i;
        };
        while (i < code.size()) {
            const QChar c = code[i];
            if (code.mid(i, 2) == "//") {
                i = code.indexOf('\n', i);
                if (i < 0)
                    break;
            } else if (code.mid(i, 2) == "/*") {
                i = code.indexOf("*/", i + 2);
                if (i < 0)
                    break;
                i += 2;
            } else if (c == '"' || c == '\'') {
                QString skipped;
                literal(&skipped);
            } else if (c.isLetter() || c == '_') {
                const qsizetype start = i;
                while (i < code.size() && (code[i].isLetterOrNumber() || code[i] == '_'))
                    ++i;
                const QString word = code.mid(start, i - start);
                skipSpace();
                if ((word != "qsTr" && word != "tr") || i >= code.size() || code[i] != '(')
                    continue;
                ++i;
                skipSpace();
                if (i >= code.size() || (code[i] != '"' && code[i] != '\'')) {
                    *problems << info.fileName() + ": not a literal: " + code.mid(start, 40);
                    continue;
                }
                QString text;
                do {
                    literal(&text);
                    skipSpace();
                } while (i < code.size() && code[i] == '"');
                // The arguments after the text, to the call's closing parenthesis.
                int depth = 0, commas = 0;
                while (i < code.size()) {
                    const QChar d = code[i];
                    if (d == '"' || d == '\'') {
                        QString skipped;
                        literal(&skipped);
                        continue;
                    }
                    if (d == '(' || d == '[' || d == '{')
                        ++depth;
                    else if ((d == ')' || d == ']' || d == '}') && depth-- == 0)
                        break;
                    else if (d == ',' && depth == 0)
                        ++commas;
                    ++i;
                }
                found[text] = found.value(text) || commas >= 2;
            } else {
                ++i;
            }
        }
    }
    return found;
}

// A synthetic exec request as agent-secret sends it, with fields replaced.
QByteArray payload(const QJsonObject &overrides = {}) {
    QJsonObject o{
        {"operation", "exec"},
        {"request_id", "req_test"},
        {"nonce", "nonce_test"},
        {"reason", "Synthetic check"},
        {"command", QJsonArray{"/usr/bin/sh", "-c", "test -n \"$TOKEN\""}},
        {"cwd", "/tmp/project"},
        {"resolved_executable", "/usr/bin/bash"},
        {"expires_at", QDateTime::currentDateTimeUtc().addSecs(120).toString(Qt::ISODateWithMs)},
        {"request_ttl_seconds", 120},
        {"resources", QJsonArray{QJsonObject{{"alias", "TOKEN"}, {"ref", "op://Example/Item/token"}, {"account", "Work"}}}},
    };
    for (auto it = overrides.begin(); it != overrides.end(); ++it)
        o.insert(it.key(), it.value());
    return QJsonDocument(o).toJson();
}

} // namespace

class ApproverTests : public QObject {
    Q_OBJECT

private slots:
    void initTestCase() { QQuickStyle::setStyle("Material"); }

    void requestReadsTheBrokerPayload() {
        QString error;
        std::unique_ptr<Request> r(Request::parse(payload(), &error));
        QVERIFY2(r, qPrintable(error));
        QVERIFY(r->exec());
        QCOMPARE(r->program(), QString("bash"));
        QCOMPARE(r->programPath(), QString("/usr/bin/bash"));
        QCOMPARE(r->commandLine(), QString("/usr/bin/sh -c 'test -n \"$TOKEN\"'"));
        QCOMPARE(r->secrets().size(), 1);
        QCOMPARE(r->secrets().first().toMap().value("ref").toString(), QString("op://Example/Item/token"));
        QCOMPARE(r->accounts(), QStringList{"Work"});
        QVERIFY(r->warnings().isEmpty());
        QVERIFY(r->remainingSeconds() > 100 && r->remainingSeconds() <= 120);
    }

    void requestRejectsWhatItCannotShow() {
        QString error;
        QVERIFY(!Request::parse("not json", &error));
        QVERIFY(!Request::parse(payload({{"operation", "session_create"}}), &error));
        QVERIFY(!Request::parse(payload({{"resources", QJsonArray()}}), &error));
        QVERIFY(!Request::parse(payload({{"expires_at", "soon"}}), &error));
    }

    void untrustedTextIsEscaped() {
        // A reason that fakes a second line or reverses text shows its escapes.
        QCOMPARE(Request::escape(QString("check\nApproved") + QChar(0x202e)), QString("check\\nApproved\\u202e"));
        QCOMPARE(Request::escape(QString("a") + QChar(0x200b) + "b"), QString("a\\u200bb"));
        QCOMPARE(Request::escape("a\\nb"), QString("a\\\\nb"));
        QCOMPARE(Request::escape(QStringLiteral("\U0001f600\U000e0061")), QStringLiteral("\U0001f600\\U000e0061"));
        QCOMPARE(Request::escape(QString::fromUtf8("café → ok")), QString::fromUtf8("café → ok"));
        // Argument boundaries survive: one argument with a space stays one.
        QCOMPARE(Request::shellQuote({"tool", "one two", "it's", "--x=1"}),
                 QString("tool 'one two' 'it'\\''s' --x=1"));
    }

    void warningsCompose() {
        QJsonArray many;
        for (int i = 0; i < 6; ++i)
            many << QJsonObject{{"alias", QString("S%1").arg(i)}, {"ref", "op://V/I/f"}, {"account", "Work"}};
        std::unique_ptr<Request> r(Request::parse(payload({{"resources", many},
                                                           {"allow_mutable_executable", true},
                                                           {"override_env", true},
                                                           {"overridden_aliases", QJsonArray{"S1"}},
                                                           {"code_loading_environment", QJsonArray{"NODE_OPTIONS"}}}),
                                                  nullptr));
        QVERIFY(r);
        QCOMPARE(r->warnings().size(), 4);
        QVERIFY(r->warnings().join('|').contains("NODE_OPTIONS"));
        QVERIFY(r->warnings().join('|').contains("6 secrets"));
        // Five secrets is below the threshold.
        many.removeLast();
        std::unique_ptr<Request> five(Request::parse(payload({{"resources", many}}), nullptr));
        QVERIFY(five->warnings().isEmpty());
    }

    void approvalWaitsUntilArmedAndDecidesOnce() {
        std::unique_ptr<Request> r(Request::parse(payload(), nullptr));
        QSignalSpy decided(r.get(), &Request::decided);
        r->approve();
        QCOMPARE(decided.count(), 0);
        r->arm();
        QTRY_VERIFY(r->armed());
        r->approve();
        r->deny();
        QCOMPARE(decided.count(), 1);
        QCOMPARE(decided.first().first().toBool(), true);
    }

    void expiryDenies() {
        std::unique_ptr<Request> r(Request::parse(
            payload({{"expires_at", QDateTime::currentDateTimeUtc().addMSecs(300).toString(Qt::ISODateWithMs)}}), nullptr));
        QSignalSpy decided(r.get(), &Request::decided);
        r->arm();
        QTRY_COMPARE(decided.count(), 1);
        QCOMPARE(decided.first().first().toBool(), false);
        r->approve();
        QCOMPARE(decided.count(), 1);
    }
    void themeFallsBack() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#FFD60A"));
        QCOMPARE(theme.accentForeground(), QColor("black"));
        QVERIFY(!theme.light());
        QCOMPARE(theme.radius(), 0);
    }

    void themeReadsThePalette() {
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.path() + "/theme/colors.toml", "mode = \"light\"\n"
                                                         "theme_type = \"dark\"\n"
                                                         "accent = \"#112233\"\n"
                                                         "bg = #fafafa # paper\n"
                                                         "foreground = '#202020'\n"
                                                         "color1 = \"#aa0000\"\n"));

        Theme theme(dir.path());
        QCOMPARE(theme.accent(), QColor("#112233"));
        QCOMPARE(theme.accentForeground(), QColor("white"));
        QCOMPARE(theme.background(), QColor("#fafafa"));
        QCOMPARE(theme.foreground(), QColor("#202020"));
        QCOMPARE(theme.colors().value("red").value<QColor>(), QColor("#aa0000"));
        QVERIFY(theme.light());
    }

    void themeAsksHyprlandAgainOnlyWhenItReloads() {
        // The fake Hyprland lives outside the theme directory, whose changes
        // the Theme also follows.
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));

        // Once on start, and once more when the event socket connects.
        Theme theme(dir.path(), nullptr, command, events.fullServerName());
        QTRY_VERIFY(events.hasPendingConnections());
        QLocalSocket *hyprland = events.nextPendingConnection();
        QTRY_COMPARE(lines(hypr.filePath("calls")), 2);
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":10}"));
        QTest::qWait(300);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        // Events arrive in pieces; only a whole configreloaded line counts.
        hyprland->write("activewindow>>kitty,~\nconfigrel");
        hyprland->flush();
        QTest::qWait(100);
        QCOMPARE(lines(hypr.filePath("calls")), 2);
        hyprland->write("oaded>>\n");
        QTRY_COMPARE(theme.radius(), 10);
        QCOMPARE(lines(hypr.filePath("calls")), 3);
    }

    void themeReachesHyprlandOnceItListens() {
        QTemporaryDir dir, hypr;
        const QString command = fakeHyprctl(hypr.path());
        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":4}"));
        Theme theme(dir.path(), nullptr, command, hypr.filePath("events.sock"));
        QTRY_COMPARE(theme.radius(), 4);

        QVERIFY(write(hypr.filePath("response.json"), "{\"int\":8}"));
        QLocalServer events;
        QVERIFY(events.listen(hypr.filePath("events.sock")));
        QTRY_VERIFY_WITH_TIMEOUT(events.hasPendingConnections(), 5000);
        QTRY_COMPARE(theme.radius(), 8);
    }

    void translatorFallsBackToEnglish() {
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("en"));
        QVERIFY(translator.translate("Main", "Save").isNull());
    }

    void translatorFollowsTheLanguageFile() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "pt-BR\n"));
        QVERIFY(write(dir.path() + "/pt.json", R"({"Save": "Guardar", "Open": "Abrir"})"));
        QVERIFY(write(dir.path() + "/pt-BR.json", R"({"Save": "Salvar"})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.language(), QString("pt-BR"));
        QCOMPARE(translator.translate("Main", "Save"), QString("Salvar"));
        QCOMPARE(translator.translate("Main", "Open"), QString("Abrir"));
        QVERIFY(translator.translate("Main", "Quit").isNull());
    }

    void translatorSeesAFirstPick() {
        // Before the first pick there is no ~/.config/omarchy to watch.
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/da.json", R"({"Save": "Gem"})"));
        Translator translator(dir.path() + "/omarchy/language", dir.path());
        QVERIFY(QDir(dir.path()).mkpath("omarchy"));
        QVERIFY(write(dir.path() + "/omarchy/language", "da\n"));
        QTRY_COMPARE(translator.translate("Main", "Save"), QString("Gem"));
    }

    void translatorPicksPluralForms() {
        QTemporaryDir dir;
        QVERIFY(write(dir.path() + "/language", "ru\n"));
        QVERIFY(write(dir.path() + "/en.json", R"({"%n clips": {"one": "%n clip", "other": "%n clips"},
                                                   "%n files": {"one": "%n file", "other": "%n files"}})"));
        QVERIFY(write(dir.path() + "/ru.json", R"({"%n clips": {"one": "%n клип", "few": "%n клипа", "many": "%n клипов", "other": "%n клипа"}})"));

        Translator translator(dir.path() + "/language", dir.path());
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 21), QString("%n клип"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 22), QString("%n клипа"));
        QCOMPARE(translator.translate("Main", "%n clips", nullptr, 25), QString("%n клипов"));
        // An untranslated counted string falls back to English, with English rules.
        QCOMPARE(translator.translate("Main", "%n files", nullptr, 21), QString("%n files"));
    }

    void englishCatalogListsEveryString() {
        // en.json is what translators work from: every text the sources
        // translate is in it, as itself or, when counted, as its English
        // plural forms, and nothing else is.
        const QString sources = QFileInfo(QFINDTESTDATA("../src/Main.qml")).absolutePath();
        QStringList problems;
        const QMap<QString, bool> used = translatables(sources, &problems);
        const QJsonObject english = readCatalog(sources + "/i18n/en.json");
        for (auto it = used.begin(); it != used.end(); ++it) {
            const QJsonValue value = english.value(it.key());
            if (value.isUndefined())
                problems << "missing from en.json: " + it.key();
            else if (it.value() && (value.toObject().keys() != QStringList{"one", "other"}
                                    || value.toObject().value("other").toString() != it.key()))
                problems << "counted, so needs its one and other forms: " + it.key();
            else if (!it.value() && value.toString() != it.key())
                problems << "should be itself: " + it.key();
        }
        for (const QString &key : english.keys())
            if (!used.contains(key))
                problems << "in en.json but no source translates it: " + key;
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void catalogsMatchTheEnglishOne() {
        // A catalog may lack a string (it shows in English meanwhile), but what
        // it has translates something in en.json, with the same placeholders,
        // and a counted string has every form its language uses.
        const QString folder = QFileInfo(QFINDTESTDATA("../src/i18n/en.json")).absolutePath();
        const QJsonObject english = readCatalog(folder + "/en.json");
        QStringList problems;
        for (const QFileInfo &file : QDir(folder).entryInfoList({"*.json"}, QDir::Files)) {
            const QString code = file.completeBaseName();
            const QJsonObject catalog = readCatalog(file.filePath());
            if (catalog.isEmpty())
                problems << code + ": not a JSON object, or empty";
            // Some languages reach a form only at a million ("many" in French).
            QSet<QString> categories{"other", Translator::pluralCategory(code, 1000000)};
            for (long long n = 0; n <= 1000; ++n)
                categories << Translator::pluralCategory(code, n);
            for (auto it = catalog.begin(); it != catalog.end(); ++it) {
                const QString where = code + ": " + it.key() + ": ";
                const QJsonValue source = english.value(it.key());
                if (source.isUndefined()) {
                    problems << where + "not in en.json";
                } else if (source.isString()) {
                    if (!it.value().isString() || it.value().toString().isEmpty())
                        problems << where + "needs a translation";
                    else if (placeholders(it.value().toString()) != placeholders(it.key()))
                        problems << where + "has other placeholders than the English";
                } else {
                    const QJsonObject forms = it.value().toObject();
                    const QStringList wanted = placeholders(source.toObject().value("other").toString());
                    for (const QString &category : categories)
                        if (forms.value(category).toString().isEmpty())
                            problems << where + "needs its " + category + " form";
                    // A form other than "other" may say its number in words.
                    for (auto form = forms.begin(); form != forms.end(); ++form) {
                        const QStringList has = placeholders(form.value().toString());
                        QStringList needed = wanted;
                        if (form.key() != "other")
                            needed.removeIf([&](const QString &p) { return p.endsWith('n') && !has.contains(p); });
                        if (has != needed)
                            problems << where + form.key() + " has other placeholders than the English";
                    }
                }
            }
        }
        QVERIFY2(problems.isEmpty(), qPrintable(problems.join('\n')));
    }

    void healthCheckNeedsNeitherDesktopNorInput() {
        QProcess check;
        auto env = QProcessEnvironment::systemEnvironment();
        env.insert("QT_QPA_PLATFORM", "nonexistent");
        check.setProcessEnvironment(env);
        check.start(QCoreApplication::applicationDirPath() + "/agent-secret-approver", {"--check-health"});
        QVERIFY(check.waitForFinished(5000));
        QCOMPARE(check.exitStatus(), QProcess::NormalExit);
        QCOMPARE(check.exitCode(), 0);
        QVERIFY(check.readAllStandardOutput().isEmpty());
    }

    void reviewDetails_data() {
        QTest::addColumn<QString>("argv0");
        QTest::addColumn<QString>("path");
        QTest::addColumn<bool>("showPath");
        QTest::addColumn<QString>("palette");
        QTest::addColumn<QColor>("ink");
        QTest::newRow("prefix") << QString("/bin/bash2") << QString("/bin/bash") << true
                                << QString("background=#111111\nred=#111111") << QColor("white");
        QTest::newRow("quoted exact") << QString("/my tools/bash") << QString("/my tools/bash") << false
                                      << QString("background=#ffffff\nred=#ffffff") << QColor("black");
        // The red tint pushes the panel above the black/white crossover.
        QTest::newRow("tinted") << QString("sh") << QString("/bin/bash") << true
                                << QString("background=#747474\nred=#aaaaaa") << QColor("black");
    }

    void reviewDetails() {
        QFETCH(QString, argv0);
        QFETCH(QString, path);
        QFETCH(bool, showPath);
        QFETCH(QString, palette);
        QFETCH(QColor, ink);
        QTemporaryDir dir;
        QVERIFY(QDir(dir.path()).mkpath("theme"));
        QVERIFY(write(dir.filePath("theme/colors.toml"), palette.toUtf8()));
        Theme theme(dir.path());
        Translator translator(dir.filePath("language"));
        QJsonArray many;
        for (int i = 0; i < 20; ++i)
            many << QJsonObject{{"alias", QString("S%1").arg(i)}, {"ref", "op://V/I/f"}};
        std::unique_ptr<Request> request(Request::parse(payload({{"command", QJsonArray{argv0, "-v"}},
            {"resolved_executable", path}, {"resources", many}}), nullptr));
        QQmlApplicationEngine engine;
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("request", request.get());
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(QTest::qWaitForWindowExposed(window));
        auto *body = item(window->contentItem(), "body");
        auto *resolved = item(body, "resolved");
        QVERIFY(resolved);
        QCOMPARE(resolved->isVisible(), showPath);
        QCOMPARE(resolved->property("text").toString().remove(QChar(0x200b)), "runs " + path);
        for (const auto *name : {"command", "folder"}) {
            auto *field = item(body, name);
            QVERIFY(field->mapToItem(body, QPointF(0, field->height())).y() <= body->height());
            QVERIFY(field->mapToItem(item(body, "secrets"), QPointF()).y() < 0);
        }
        auto *warning = item(body, "warningText");
        QVERIFY(warning && warning->isVisible());
        QCOMPARE(warning->property("color").value<QColor>(), ink);
    }

    void windowAnswersOnlyDeliberateKeys() {
        // A temp language and theme, so the test never depends on the desktop's.
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        QCoreApplication::installTranslator(&translator);
        Theme theme(dir.path());
        std::unique_ptr<Request> request(Request::parse(payload(), nullptr));
        QSignalSpy decided(request.get(), &Request::decided);

        QQmlApplicationEngine engine;
        QStringList warnings;
        connect(&engine, &QQmlEngine::warnings, this, [&](const QList<QQmlError> &errors) {
            for (const auto &error : errors)
                warnings << error.toString();
        });
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("request", request.get());
        engine.load(QUrl("qrc:/Main.qml"));
        QVERIFY(!engine.rootObjects().isEmpty());
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(window);
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));

        // Fixed size, so Hyprland floats it.
        QCOMPARE(window->minimumSize(), window->maximumSize());
        QCOMPARE(item(window->contentItem(), "headline")->property("text").toString(), QString("Run bash with 1 secret?"));

        // Before arming, even the approval chord does nothing.
        QTest::keyClick(window, Qt::Key_Return, Qt::ControlModifier);
        QTRY_VERIFY(request->armed());
        QCOMPARE(decided.count(), 0);
        // Return and Space alone never approve.
        QTest::keyClick(window, Qt::Key_Return);
        QTest::keyClick(window, Qt::Key_Space);
        QCOMPARE(decided.count(), 0);
        QTest::keyClick(window, Qt::Key_Return, Qt::ControlModifier);
        QCOMPARE(decided.count(), 1);
        QCOMPARE(decided.first().first().toBool(), true);

        QVERIFY2(warnings.isEmpty(), qPrintable(warnings.join('\n')));
        QCoreApplication::removeTranslator(&translator);
    }

    void nothingToReviewIsCutOff() {
        // Long references, accounts, command and folder must show in full.
        QTemporaryDir dir;
        Translator translator(dir.path() + "/language");
        Theme theme(dir.path());
        const QString longRef = "op://Demo Infrastructure Production/Terraform State Backend Token/credential";
        std::unique_ptr<Request> request(Request::parse(
            payload({{"cwd", "/home/demo/src/infrastructure/terraform/gcp/production/metrics-collector"},
                     {"command", QJsonArray{"terraform", "-chdir=infra/terraform/gcp/production/metrics-collector", "plan",
                                            "-out=/tmp/metrics-collector-deploy-main.tfplan"}},
                     {"resources", QJsonArray{QJsonObject{{"alias", "TF_STATE_BACKEND_TOKEN"}, {"ref", longRef}, {"account", "my.1password.com"}},
                                              QJsonObject{{"alias", "B"}, {"ref", "op://V/I/f"}, {"account", "work.1password.com"}}}}}),
            nullptr));
        QQmlApplicationEngine engine;
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("request", request.get());
        engine.load(QUrl("qrc:/Main.qml"));
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(QTest::qWaitForWindowExposed(window));

        QStringList shown, cut;
        std::function<void(QQuickItem *)> walk = [&](QQuickItem *from) {
            for (auto *child : from->childItems()) {
                if (child->isVisible() && child->property("truncated").toBool())
                    cut << child->property("text").toString();
                if (child->isVisible() && child->property("text").isValid())
                    shown << child->property("text").toString().remove(QChar(0x200b));
                walk(child);
            }
        };
        walk(window->contentItem());
        QVERIFY2(cut.isEmpty(), qPrintable(cut.join('\n')));
        QVERIFY(shown.contains(longRef));
        QVERIFY(shown.contains("work.1password.com"));
        QVERIFY(shown.contains("/home/demo/src/infrastructure/terraform/gcp/production/metrics-collector"));
    }

    void escapeDenies() {
        QTemporaryDir dir;
        Theme theme(dir.path());
        std::unique_ptr<Request> request(Request::parse(payload(), nullptr));
        QSignalSpy decided(request.get(), &Request::decided);
        QQmlApplicationEngine engine;
        Translator translator(dir.path() + "/language");
        engine.rootContext()->setContextProperty("translator", &translator);
        engine.rootContext()->setContextProperty("theme", &theme);
        engine.rootContext()->setContextProperty("request", request.get());
        engine.load(QUrl("qrc:/Main.qml"));
        auto *window = qobject_cast<QQuickWindow *>(engine.rootObjects().first());
        QVERIFY(QTest::qWaitForWindowExposed(window));
        window->requestActivate();
        QVERIFY(QTest::qWaitForWindowActive(window));
        QTest::keyClick(window, Qt::Key_Escape);
        QCOMPARE(decided.count(), 1);
        QCOMPARE(decided.first().first().toBool(), false);
    }
};

QTEST_MAIN(ApproverTests)
#include "approver_tests.moc"
