#pragma once

#include <QDateTime>
#include <QObject>
#include <QStringList>
#include <QTimer>
#include <QVariantList>

// One approval request from agent-secret, read once from stdin, and its
// answer. Every string an agent controls is escaped before QML sees it, and
// QML shows it as plain text, so a reason can't draw controls or reorder text.
class Request : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool exec READ exec CONSTANT)
    Q_PROPERTY(QString reason READ reason CONSTANT)
    Q_PROPERTY(QString directory READ directory CONSTANT)
    Q_PROPERTY(QString program READ program CONSTANT)
    Q_PROPERTY(QString programPath READ programPath CONSTANT)
    Q_PROPERTY(bool showProgramPath READ showProgramPath CONSTANT)
    Q_PROPERTY(QString commandLine READ commandLine CONSTANT)
    Q_PROPERTY(QVariantList secrets READ secrets CONSTANT)
    Q_PROPERTY(QStringList accounts READ accounts CONSTANT)
    Q_PROPERTY(QStringList warnings READ warnings CONSTANT)
    Q_PROPERTY(double ttlSeconds READ ttlSeconds CONSTANT)
    Q_PROPERTY(double remainingSeconds READ remainingSeconds NOTIFY tick)
    Q_PROPERTY(bool armed READ armed NOTIFY armedChanged)

public:
    // Parses the JSON payload; on failure returns null and sets *error.
    static Request *parse(const QByteArray &json, QString *error, QObject *parent = nullptr);

    bool exec() const { return m_exec; }
    QString reason() const { return m_reason; }
    QString directory() const { return m_directory; }
    QString program() const { return m_program; }
    QString programPath() const { return m_programPath; }
    bool showProgramPath() const { return m_showProgramPath; }
    QString commandLine() const { return m_commandLine; }
    QVariantList secrets() const { return m_secrets; }
    QStringList accounts() const { return m_accounts; }
    QStringList warnings() const { return m_warnings; }
    QString requestID() const { return m_requestID; }
    double ttlSeconds() const { return m_ttl; }
    double remainingSeconds() const;
    bool armed() const { return m_armed; }

    // Approval is ignored until the dialog has been on screen for armDelay, so
    // keys typed into another window as the dialog appears can't approve it.
    Q_INVOKABLE void arm();
    Q_INVOKABLE void approve();
    Q_INVOKABLE void deny();

    static QString escape(const QString &untrusted);
    static QString shellQuote(const QStringList &argv);
    static constexpr int armDelay = 600;

signals:
    void tick();
    void armedChanged();
    // Emitted once: the first answer wins, including the timeout's.
    void decided(bool approved);

private:
    explicit Request(QObject *parent) : QObject(parent) {}
    void finish(bool approved);

    bool m_exec = true;
    bool m_showProgramPath = false;
    QString m_requestID, m_reason, m_directory, m_program, m_programPath, m_commandLine;
    QVariantList m_secrets;
    QStringList m_accounts, m_warnings;
    QDateTime m_expiresAt;
    double m_ttl = 0;
    bool m_armed = false, m_done = false;
    QTimer m_clock, m_arming;
};
