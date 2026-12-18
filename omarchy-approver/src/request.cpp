#include "request.h"

#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QRegularExpression>
#include <algorithm>

namespace {

QString fail(QString *error, const QString &message) {
    if (error)
        *error = message;
    return {};
}

} // namespace

// Control characters, line breaks and invisible formatting (bidi overrides,
// zero-width joiners) become visible escapes, so what the reviewer reads is
// what the agent sent.
QString Request::escape(const QString &untrusted) {
    QString out;
    out.reserve(untrusted.size());
    for (const char32_t u : untrusted.toUcs4()) {
        if (u == '\\')
            out += QStringLiteral("\\\\");
        else if (u == '\n')
            out += QStringLiteral("\\n");
        else if (u == '\t')
            out += QStringLiteral("\\t");
        else if (u == '\r')
            out += QStringLiteral("\\r");
        else if (u < 0x20 || (u >= 0x7f && u < 0xa0) || u == 0x2028 || u == 0x2029
                 || QChar::category(u) == QChar::Other_Format)
            out += u <= 0xffff ? QStringLiteral("\\u%1").arg(uint(u), 4, 16, QChar('0'))
                               : QStringLiteral("\\U%1").arg(uint(u), 8, 16, QChar('0'));
        else
            out += QChar::fromUcs4(u);
    }
    return out;
}

// The command as a shell would take it back: plain words stay bare, anything
// else is single-quoted, so argument boundaries are never ambiguous.
QString Request::shellQuote(const QStringList &argv) {
    static const QRegularExpression plain(QStringLiteral("^[A-Za-z0-9_@%+=:,./-]+$"));
    QStringList words;
    for (const QString &arg : argv) {
        if (plain.match(arg).hasMatch())
            words << arg;
        else
            words << "'" + QString(arg).replace("'", "'\\''") + "'";
    }
    return words.join(' ');
}

Request *Request::parse(const QByteArray &json, QString *error, QObject *parent) {
    QJsonParseError parseError;
    const QJsonDocument document = QJsonDocument::fromJson(json, &parseError);
    if (!document.isObject())
        return fail(error, QStringLiteral("the request is not a JSON object")), nullptr;
    const QJsonObject o = document.object();

    const QString operation = o.value("operation").toString();
    if (operation != "exec" && operation != "item_describe")
        return fail(error, QStringLiteral("unsupported operation")), nullptr;
    const QString id = o.value("request_id").toString();
    if (id.isEmpty())
        return fail(error, QStringLiteral("the request has no ID")), nullptr;
    const QDateTime expires = QDateTime::fromString(o.value("expires_at").toString(), Qt::ISODateWithMs);
    if (!expires.isValid())
        return fail(error, QStringLiteral("the request has no valid expiry")), nullptr;
    const QJsonArray resources = o.value("resources").toArray();
    if (resources.isEmpty())
        return fail(error, QStringLiteral("the request names no secrets")), nullptr;

    auto *r = new Request(parent);
    r->m_exec = operation == "exec";
    r->m_requestID = id;
    r->m_expiresAt = expires;
    r->m_ttl = std::max(0.0, o.value("request_ttl_seconds").toDouble());
    r->m_reason = escape(o.value("reason").toString());
    r->m_directory = escape(o.value("cwd").toString());

    QStringList argv;
    for (const QJsonValue &arg : o.value("command").toArray())
        argv << arg.toString();
    r->m_commandLine = escape(shellQuote(argv));
    const QString resolved = o.value("resolved_executable").toString();
    r->m_programPath = escape(resolved);
    r->m_showProgramPath = !resolved.isEmpty() && resolved != argv.value(0);
    r->m_program = escape(QFileInfo(resolved).fileName());

    for (const QJsonValue &value : resources) {
        const QJsonObject resource = value.toObject();
        const QString account = escape(resource.value("account").toString());
        r->m_secrets << QVariantMap{{"alias", escape(resource.value("alias").toString())},
                                    {"ref", escape(resource.value("ref").toString())},
                                    {"account", account}};
        if (!r->m_accounts.contains(account))
            r->m_accounts << account;
    }

    auto list = [](const QJsonValue &value) {
        QStringList names;
        for (const QJsonValue &name : value.toArray())
            names << escape(name.toString());
        return names.join(", ");
    };
    if (o.value("allow_mutable_executable").toBool())
        r->m_warnings << tr("The program file can change before it runs");
    if (o.value("override_env").toBool())
        r->m_warnings << tr("Replaces variables already set: %1").arg(list(o.value("overridden_aliases")));
    if (!o.value("code_loading_environment").toArray().isEmpty())
        r->m_warnings << tr("Code-loading variables are set: %1").arg(list(o.value("code_loading_environment")));
    if (r->m_exec && resources.size() >= 6)
        r->m_warnings << tr("%Ln secrets in one request", "", int(resources.size()));

    r->m_clock.setInterval(250);
    connect(&r->m_clock, &QTimer::timeout, r, [r] {
        emit r->tick();
        if (r->remainingSeconds() <= 0)
            r->finish(false);
    });
    r->m_clock.start();
    r->m_arming.setSingleShot(true);
    r->m_arming.setInterval(armDelay);
    connect(&r->m_arming, &QTimer::timeout, r, [r] {
        r->m_armed = true;
        emit r->armedChanged();
    });
    return r;
}

double Request::remainingSeconds() const {
    return std::max<qint64>(0, QDateTime::currentDateTimeUtc().msecsTo(m_expiresAt)) / 1000.0;
}

void Request::arm() {
    if (!m_armed && !m_arming.isActive() && !m_done)
        m_arming.start();
}

void Request::approve() {
    if (m_armed && remainingSeconds() > 0)
        finish(true);
}

void Request::deny() { finish(false); }

void Request::finish(bool approved) {
    if (m_done)
        return;
    m_done = true;
    m_clock.stop();
    m_arming.stop();
    emit decided(approved);
}
