import { DatabaseSync, backup as sqliteBackup } from 'node:sqlite';
import {
  closeSync,
  constants,
  existsSync,
  linkSync,
  lstatSync,
  mkdirSync,
  mkdtempSync,
  openSync,
  rmSync,
} from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { randomUUID } from 'node:crypto';
import type { AiReview, Assessment, Config, Decision, Evidence, Notification } from './types.js';
import { hash, canonicalHash } from './util.js';
import { evidenceContent } from './shield-inputs.js';
import { decide } from './assessment.js';
import {
  aggregatePilotReport,
  validatePilotWindow,
  PilotReportError,
  type PilotWindow,
  type PilotReport,
} from './pilot-report.js';
import {
  validateRetentionPolicy,
  type PruneCounts,
  type PruneReport,
  type RetentionPolicy,
} from './maintenance.js';

type Row = Record<string, unknown>;
export const SCHEMA_VERSION = 8;
/** A queued notification held back while its finding waits for a new analysis. */
const HELD = 'Held for reassessment';
const OPEN = `(status='pending' OR (status='failed' AND last_error='${HELD}'))`;
function verifyFile(path: string): void {
  // Closing any descriptor for a live SQLite inode releases this process's POSIX locks.
  // Inspect existing files without opening them, including when another Store is already open.
  const stat = lstatSync(path);
  // SQLite deletes the -wal and -shm files when the last connection to a database closes. A file
  // that another process is deleting can still be found with no links left (macOS reports this);
  // it is gone, not a hard link.
  if (stat.nlink === 0)
    throw Object.assign(new Error(`${path} was removed while it was being checked`), { code: 'ENOENT' });
  if (!stat.isFile() || stat.nlink !== 1)
    throw new Error('Database paths must be regular files without symbolic or hard links');
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0)
    throw new Error(
      'Database files must have private permissions. Stop the worker and run chmod 600 on the database and its existing sidecars before retrying.',
    );
}
function privateFile(path: string): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  try {
    // Only a new inode can be opened and closed safely outside SQLite's own file handling.
    const fd = openSync(
      path,
      constants.O_CREAT | constants.O_EXCL | constants.O_RDWR | constants.O_NOFOLLOW,
      0o600,
    );
    closeSync(fd);
  } catch (error) {
    if ((error as NodeJS.ErrnoException).code !== 'EEXIST') throw error;
  }
  verifyFile(path);
}
function existingSidecars(path: string): void {
  for (const file of [`${path}-wal`, `${path}-shm`, `${path}-journal`]) {
    try {
      verifyFile(file);
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code === 'ENOENT') continue;
      throw error;
    }
  }
}
function notification(row: Row): Notification {
  return {
    id: String(row.id),
    finding_id: String(row.finding_id),
    revision: Number(row.revision),
    channel: row.channel as Notification['channel'],
    payload: String(row.payload),
    status: row.status as Notification['status'],
    attempts: Number(row.attempts),
    available_at: Number(row.available_at),
    ...(row.accepted_at == null ? {} : { accepted_at: Number(row.accepted_at) }),
    ...(row.last_error == null ? {} : { last_error: String(row.last_error) }),
  };
}
function evidenceFingerprint(evidence: Evidence): string {
  // Links, fix commits, weaknesses and exploit-code entries are shield inputs, not a new revision.
  return hash(evidenceContent(evidence));
}
function fingerprint(a: Assessment, decision: Decision): string {
  // Article wording, source arrival order and AI phrasing are not new security events.
  return hash({
    event: a.event_id,
    system: a.system_id,
    component: a.component_id,
    category: a.category,
    applicability: a.applicability,
    news_classification: a.news_analysis?.classification ?? null,
    news_impact: a.news_analysis?.impact ?? null,
    severity: a.source_severity,
    priority: a.priority,
    exploited: a.exploited,
    withdrawn: a.withdrawn ?? false,
    active: a.active !== false,
    fix: a.fix ?? null,
    remediation: a.remediation
      ? {
          status: a.remediation.status,
          artifact_digest: a.remediation.artifact_digest,
          configuration: a.remediation.configuration,
        }
      : null,
    action: decision.action,
  });
}
/**
 * The fingerprints earlier releases stored for the same finding. A finding saved by an earlier
 * release and unchanged in everything that release compared is not a new revision: an upgrade must
 * not re-send alerts or drop acknowledgements. Keep one entry per released fingerprint format.
 */
function earlierFingerprints(a: Assessment, decision: Decision): string[] {
  // A snapshot packed before the alpha tag (schema 4).
  const alpha = {
    event: a.event_id,
    system: a.system_id,
    component: a.component_id,
    category: a.category,
    applicability: a.applicability,
    severity: a.source_severity,
    priority: a.priority,
    exploited: a.exploited,
    withdrawn: a.withdrawn ?? false,
    active: a.active !== false,
    fix: a.fix ?? null,
    action: decision.action,
  };
  // The tagged 0.1.0-alpha.0 (schema 5) and later development builds (schema 6) have the news fields.
  const { event, system, component, category, applicability, ...rest } = alpha;
  const withNews = {
    event,
    system,
    component,
    category,
    applicability,
    news_classification: a.news_analysis?.classification ?? null,
    news_impact: a.news_analysis?.impact ?? null,
    ...rest,
  };
  return [hash(alpha), hash(withNews)];
}

/** Durable state for one local worker. Stores evidence and results, never provider credentials. */
export class Store {
  readonly #db: DatabaseSync;
  readonly #path: string;
  /** Collect one consistent read-only snapshot from an existing local database. */
  static readPilotReport(database: string, window: PilotWindow): PilotReport {
    const now = Date.now();
    const range = validatePilotWindow(window, now);
    if (typeof database !== 'string' || !database || database === ':memory:')
      throw new PilotReportError('database');
    let reader: Store | undefined;
    try {
      reader = new Store(database, { readOnly: true });
      reader.#db.exec('PRAGMA query_only=ON; PRAGMA trusted_schema=OFF; BEGIN');
      const report = aggregatePilotReport(reader.#db, range, now);
      reader.#db.exec('COMMIT');
      return report;
    } catch (error) {
      if (error instanceof PilotReportError) throw error;
      throw new PilotReportError('database');
    } finally {
      // Closing also releases an unfinished read transaction on failure.
      try {
        reader?.close();
      } catch {
        throw new PilotReportError('database');
      }
    }
  }
  constructor(path: string, options: { readOnly?: boolean; migrate?: boolean } = {}) {
    this.#path = path === ':memory:' ? path : resolve(path);
    if (this.#path !== ':memory:') {
      if ((options.readOnly || options.migrate === false) && !existsSync(this.#path))
        throw new Error('Database does not exist; run scan or start first');
      if (options.readOnly) verifyFile(this.#path);
      else privateFile(this.#path);
      existingSidecars(this.#path);
    }
    this.#db = new DatabaseSync(this.#path, { readOnly: options.readOnly ?? false });
    try {
      this.#db.exec('PRAGMA busy_timeout = 5000; PRAGMA foreign_keys = ON;');
      const version = Number((this.#db.prepare('PRAGMA user_version').get() as Row).user_version);
      if (version > SCHEMA_VERSION)
        throw new Error(`Database schema ${version} is newer than supported schema ${SCHEMA_VERSION}`);
      if (version < SCHEMA_VERSION && (options.readOnly || options.migrate === false))
        throw new Error('Database migration required; stop the worker and run scan or start first');
      if (!options.readOnly) this.#db.exec('PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;');
      if (version < SCHEMA_VERSION)
        this.#migrate(1, () => {
          this.#db.exec(`
          CREATE TABLE evidence (source TEXT NOT NULL, id TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(source,id));
          CREATE TABLE metadata (key TEXT PRIMARY KEY, value TEXT NOT NULL);
          CREATE TABLE findings (id TEXT PRIMARY KEY, payload TEXT NOT NULL, fingerprint TEXT NOT NULL, revision INTEGER NOT NULL,
            acknowledged_revision INTEGER, suppressed_until INTEGER, suppression_reason TEXT);
          CREATE TABLE notifications (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(id), revision INTEGER NOT NULL,
            channel TEXT NOT NULL CHECK(channel IN ('slack','email')), payload TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','sending','accepted','unknown','failed')),
            attempts INTEGER NOT NULL DEFAULT 0, available_at INTEGER NOT NULL, last_error TEXT,
            UNIQUE(finding_id,revision,channel));
          CREATE INDEX notifications_due ON notifications(status,available_at);
          CREATE TABLE budgets (day TEXT PRIMARY KEY, requests INTEGER NOT NULL, tokens INTEGER NOT NULL, usd REAL NOT NULL);
          PRAGMA user_version = 1;
        `);
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(2, () => {
          this.#db
            .exec(`CREATE TABLE finding_revisions (finding_id TEXT NOT NULL REFERENCES findings(id), revision INTEGER NOT NULL,
          payload TEXT NOT NULL, decision TEXT NOT NULL, recorded_at INTEGER NOT NULL, PRIMARY KEY(finding_id,revision));
          INSERT INTO finding_revisions(finding_id,revision,payload,decision,recorded_at)
            SELECT id,revision,payload,'{"action":"record","channels":[],"reason":"Imported from schema 1"}',0 FROM findings;
          PRAGMA user_version = 2;`);
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(3, () => {
          this.#db
            .exec(`CREATE TABLE evidence_revisions (source TEXT NOT NULL, id TEXT NOT NULL, content_hash TEXT NOT NULL,
          payload TEXT NOT NULL, recorded_at INTEGER NOT NULL, PRIMARY KEY(source,id,content_hash));`);
          const insert = this.#db.prepare(
            'INSERT INTO evidence_revisions(source,id,content_hash,payload,recorded_at) VALUES(?,?,?,?,?)',
          );
          for (const row of this.#db.prepare('SELECT payload FROM evidence').all()) {
            const evidence = JSON.parse(String(row.payload)) as Evidence;
            insert.run(
              evidence.source,
              evidence.id,
              evidenceFingerprint(evidence),
              String(row.payload),
              Date.parse(evidence.fetched_at) || 0,
            );
          }
          this.#db.exec('PRAGMA user_version = 3;');
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(4, () => {
          this.#db.exec(
            'CREATE INDEX IF NOT EXISTS evidence_by_id ON evidence(id); PRAGMA user_version = 4;',
          );
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(5, () => {
          this.#db.exec(`
            ALTER TABLE metadata ADD COLUMN updated_at INTEGER;
            ALTER TABLE evidence ADD COLUMN content_hash TEXT;
            ALTER TABLE evidence ADD COLUMN fetched_at INTEGER;
            ALTER TABLE findings ADD COLUMN updated_at INTEGER;
            CREATE INDEX metadata_age ON metadata(updated_at);
            CREATE INDEX evidence_age ON evidence(fetched_at);
            CREATE INDEX findings_age ON findings(updated_at);
            CREATE INDEX evidence_revisions_age ON evidence_revisions(recorded_at);
            CREATE INDEX finding_revisions_age ON finding_revisions(recorded_at);
          `);
          // Existing cache ages are unknown. Start their retention clock at migration.
          this.#db.prepare('UPDATE metadata SET updated_at=?').run(Date.now());
          for (const row of this.#db.prepare('SELECT source,id,payload FROM evidence').iterate()) {
            const value = JSON.parse(String(row.payload)) as Evidence;
            const fetched = Date.parse(value.fetched_at);
            this.#db
              .prepare('UPDATE evidence SET content_hash=?,fetched_at=? WHERE source=? AND id=?')
              .run(
                evidenceFingerprint(value),
                Number.isFinite(fetched) ? fetched : null,
                row.source!,
                row.id!,
              );
          }
          for (const row of this.#db.prepare('SELECT id,payload FROM findings').iterate()) {
            const updated = Date.parse((JSON.parse(String(row.payload)) as Assessment).updated_at);
            this.#db
              .prepare('UPDATE findings SET updated_at=? WHERE id=?')
              .run(Number.isFinite(updated) ? updated : null, row.id!);
          }
          this.#db.exec('PRAGMA user_version = 5');
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(6, () => {
          this.#db.exec(`CREATE TABLE IF NOT EXISTS ai_reviews (
            finding_id TEXT NOT NULL REFERENCES findings(id), revision INTEGER NOT NULL,
            reason TEXT NOT NULL CHECK(reason IN ('ai_general_news','ai_not_affected','ai_irrelevant')),
            status TEXT NOT NULL CHECK(status IN ('pending','investigate','dismissed','superseded')),
            evidence_refs TEXT NOT NULL, created_at INTEGER NOT NULL,
            reviewed_at INTEGER, reviewer TEXT, note TEXT,
            PRIMARY KEY(finding_id,revision),
            FOREIGN KEY(finding_id,revision) REFERENCES finding_revisions(finding_id,revision));
            CREATE INDEX IF NOT EXISTS ai_reviews_queue ON ai_reviews(status,created_at,finding_id);
            PRAGMA user_version = 6;`);
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(7, () => {
          // available_at records scheduling. Old accepted notifications have no observed receipt time.
          this.#db.exec(`ALTER TABLE notifications ADD COLUMN accepted_at INTEGER
            CHECK (accepted_at IS NULL OR (status='accepted' AND typeof(accepted_at)='integer'
            AND accepted_at BETWEEN 1 AND 8640000000000000));
            CREATE INDEX notifications_by_acceptance ON notifications(accepted_at) WHERE accepted_at IS NOT NULL;
            PRAGMA user_version = 7;`);
        });
      if (version < SCHEMA_VERSION)
        this.#migrate(8, () => {
          // The console channel. SQLite cannot change a CHECK constraint in place: the table is
          // rebuilt with the same rows and indexes. Nothing references notifications.
          this.#db
            .exec(`CREATE TABLE notifications_v8 (id TEXT PRIMARY KEY, finding_id TEXT NOT NULL REFERENCES findings(id),
            revision INTEGER NOT NULL, channel TEXT NOT NULL CHECK(channel IN ('slack','email','console')), payload TEXT NOT NULL,
            status TEXT NOT NULL CHECK(status IN ('pending','sending','accepted','unknown','failed')),
            attempts INTEGER NOT NULL DEFAULT 0, available_at INTEGER NOT NULL, last_error TEXT,
            accepted_at INTEGER CHECK (accepted_at IS NULL OR (status='accepted' AND typeof(accepted_at)='integer'
            AND accepted_at BETWEEN 1 AND 8640000000000000)),
            UNIQUE(finding_id,revision,channel));
            INSERT INTO notifications_v8(id,finding_id,revision,channel,payload,status,attempts,available_at,last_error,accepted_at)
              SELECT id,finding_id,revision,channel,payload,status,attempts,available_at,last_error,accepted_at FROM notifications;
            DROP TABLE notifications;
            ALTER TABLE notifications_v8 RENAME TO notifications;
            CREATE INDEX notifications_due ON notifications(status,available_at);
            CREATE INDEX notifications_by_acceptance ON notifications(accepted_at) WHERE accepted_at IS NOT NULL;
            PRAGMA user_version = 8;`);
        });
      if (!options.readOnly) this.#privateSidecars();
    } catch (error) {
      this.#db.close();
      throw error;
    }
  }
  #privateSidecars(): void {
    if (this.#path !== ':memory:') {
      verifyFile(this.#path);
      existingSidecars(this.#path);
    }
  }
  /**
   * Run one schema step unless another process already applied it. The version is read again inside
   * the write transaction, so two processes opening an old database cannot repeat or undo a step.
   */
  #migrate(target: number, step: () => void): void {
    this.#transaction(() => {
      const current = Number((this.#db.prepare('PRAGMA user_version').get() as Row).user_version);
      if (current > SCHEMA_VERSION)
        throw new Error(`Database schema ${current} is newer than supported schema ${SCHEMA_VERSION}`);
      if (current < target) step();
    });
  }
  #transaction<T>(fn: () => T): T {
    this.#db.exec('BEGIN IMMEDIATE');
    try {
      const value = fn();
      this.#db.exec('COMMIT');
      return value;
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }
  close(): void {
    this.#db.close();
  }
  saveEvidence(evidence: Evidence[], checkpoints: Record<string, string>): void {
    this.#transaction(() => {
      const put = this.#db.prepare(
        'INSERT INTO evidence(source,id,payload,content_hash,fetched_at) VALUES(?,?,?,?,?) ON CONFLICT(source,id) DO UPDATE SET payload=excluded.payload,content_hash=excluded.content_hash,fetched_at=excluded.fetched_at',
      );
      const get = this.#db.prepare('SELECT payload FROM evidence WHERE source=? AND id=?');
      for (const e of evidence) {
        const modified = Date.parse(e.modified_at);
        const fetched = Date.parse(e.fetched_at);
        if (!Number.isFinite(modified) || !Number.isFinite(fetched))
          throw new Error('Evidence timestamps must be valid');
        const prior = get.get(e.source, e.id);
        if (prior) {
          const old = JSON.parse(String(prior.payload)) as Evidence;
          const previousModified = Date.parse(old.modified_at);
          if (
            modified < previousModified ||
            (modified === previousModified && fetched < Date.parse(old.fetched_at))
          )
            continue;
        }
        this.#db
          .prepare(
            'INSERT INTO evidence_revisions(source,id,content_hash,payload,recorded_at) VALUES(?,?,?,?,?) ON CONFLICT(source,id,content_hash) DO NOTHING',
          )
          .run(e.source, e.id, evidenceFingerprint(e), JSON.stringify(e), fetched);
        put.run(e.source, e.id, JSON.stringify(e), evidenceFingerprint(e), fetched);
      }
      for (const [key, value] of Object.entries(checkpoints)) this.setMeta(`checkpoint:${key}`, value);
    });
  }
  evidence(): Evidence[] {
    return this.#db
      .prepare('SELECT payload FROM evidence ORDER BY source,id')
      .all()
      .map((r) => JSON.parse(String(r.payload)) as Evidence);
  }
  getEvidence(ids: readonly string[]): Evidence[] {
    if (ids.length > 10_000) throw new Error('Too many evidence identifiers');
    if (!ids.length) return [];
    return this.#db
      .prepare('SELECT payload FROM evidence WHERE id IN (SELECT value FROM json_each(?)) ORDER BY source,id')
      .all(JSON.stringify([...new Set(ids)]))
      .map((row) => JSON.parse(String(row.payload)) as Evidence);
  }
  evidenceHistory(
    source: string,
    id: string,
  ): { content_hash: string; evidence: Evidence; recorded_at: number }[] {
    return this.#db
      .prepare(
        'SELECT content_hash,payload,recorded_at FROM evidence_revisions WHERE source=? AND id=? ORDER BY recorded_at,content_hash',
      )
      .all(source, id)
      .map((row) => ({
        content_hash: String(row.content_hash),
        evidence: JSON.parse(String(row.payload)) as Evidence,
        recorded_at: Number(row.recorded_at),
      }));
  }
  checkpoints(): Record<string, string> {
    return Object.fromEntries(
      this.#db
        .prepare("SELECT key,value FROM metadata WHERE key LIKE 'checkpoint:%' ORDER BY key")
        .all()
        .map((r) => [String(r.key).slice('checkpoint:'.length), String(r.value)]),
    );
  }
  saveAssessment(
    assessment: Assessment,
    decision: Decision,
    now = Date.now(),
    digestMs = 86_400_000,
    reviewBasis?: string,
  ): void {
    if (
      !Number.isSafeInteger(now) ||
      !Number.isSafeInteger(digestMs) ||
      digestMs < 0 ||
      !Number.isSafeInteger(now + digestMs)
    )
      throw new Error('Invalid notification time');
    this.#transaction(() => {
      const old = this.#db.prepare('SELECT * FROM findings WHERE id=?').get(assessment.id) as Row | undefined;
      const references = decision.review
        ? this.#db
            .prepare(
              'SELECT source,id,content_hash FROM evidence WHERE id IN (SELECT value FROM json_each(?)) ORDER BY source,id',
            )
            .all(JSON.stringify(assessment.evidence_ids))
            .map((row) => ({
              source: String(row.source),
              id: String(row.id),
              content_hash: String(row.content_hash),
            }))
        : [];
      // Where the finding lives (inventory names and notes) is shown to the reader; it is not part
      // of the conclusion a reviewer approves, so editing a note does not ask for a new review.
      // EPSS and exploit signals change daily and mitigation status with every export; both are shown only and are
      // not part of the conclusion either.
      const {
        updated_at: _updated,
        location: _location,
        epss: _epss,
        exploit_signals: _signals,
        mitigations: _mitigations,
        ...reviewedAssessment
      } = assessment;
      // Ordinary alert deduplication stays semantic. A human review instead binds the exact
      // supplied conclusion, source content and host inventory/model context, excluding scan time.
      const signature = decision.review
        ? canonicalHash({
            finding: fingerprint(assessment, decision),
            review: decision.review,
            assessment: reviewedAssessment,
            evidence: references,
            basis: reviewBasis ?? null,
          })
        : fingerprint(assessment, decision);
      const changed =
        !old ||
        (signature !== old.fingerprint &&
          !earlierFingerprints(assessment, decision).includes(String(old.fingerprint)));
      const revision = old ? Number(old.revision) + (changed ? 1 : 0) : 1;
      this.#db
        .prepare(
          `INSERT INTO findings(id,payload,fingerprint,revision,updated_at) VALUES(?,?,?,?,?)
        ON CONFLICT(id) DO UPDATE SET payload=excluded.payload,fingerprint=excluded.fingerprint,revision=excluded.revision,updated_at=excluded.updated_at`,
        )
        .run(
          assessment.id,
          JSON.stringify(assessment),
          signature,
          revision,
          Number.isFinite(Date.parse(assessment.updated_at)) ? Date.parse(assessment.updated_at) : null,
        );
      if (changed)
        this.#db
          .prepare(
            'INSERT INTO finding_revisions(finding_id,revision,payload,decision,recorded_at) VALUES(?,?,?,?,?)',
          )
          .run(assessment.id, revision, JSON.stringify(assessment), JSON.stringify(decision), now);
      if (changed || !decision.review)
        this.#db
          .prepare(
            "UPDATE ai_reviews SET status='superseded' WHERE finding_id=? AND status IN ('pending','investigate')",
          )
          .run(assessment.id);
      if (decision.review && assessment.active !== false && !assessment.withdrawn)
        this.#db
          .prepare(
            `INSERT INTO ai_reviews(finding_id,revision,reason,status,evidence_refs,created_at)
          VALUES(?,?,?,'pending',?,?) ON CONFLICT(finding_id,revision) DO NOTHING`,
          )
          .run(assessment.id, revision, decision.review, JSON.stringify(references), now);
      if (changed)
        this.#db
          .prepare(
            `UPDATE notifications SET status='failed',last_error='Superseded by a newer assessment' WHERE finding_id=? AND ${OPEN}`,
          )
          .run(assessment.id);
      // A changed routing configuration can stop a pending delivery without creating a duplicate in retained channels.
      const channels = decision.action === 'record' ? [] : [...new Set(decision.channels)];
      for (const channel of ['slack', 'email', 'console'] as const)
        if (!channels.includes(channel)) {
          this.#db
            .prepare(
              `UPDATE notifications SET status='failed',last_error='Notification policy no longer selects this destination' WHERE finding_id=? AND channel=? AND ${OPEN}`,
            )
            .run(assessment.id, channel);
        }
      const payload = JSON.stringify({ assessment, reason: decision.reason, mode: decision.action });
      // Cosmetic updates are not a new alert, but an unsent alert should carry the latest evidence.
      // Keep its original schedule/attempts; accepted and in-flight payloads remain immutable.
      this.#db
        .prepare("UPDATE notifications SET payload=? WHERE finding_id=? AND revision=? AND status='pending'")
        .run(payload, assessment.id, revision);
      if (
        decision.action === 'record' ||
        Number(old?.acknowledged_revision) === revision ||
        Number(old?.suppressed_until ?? 0) > now
      )
        return;
      const availableAt =
        decision.action === 'digest' && digestMs > 0 ? (Math.floor(now / digestMs) + 1) * digestMs : now;
      for (const channel of channels)
        this.#db
          .prepare(
            `INSERT INTO notifications(id,finding_id,revision,channel,payload,status,available_at)
        VALUES(?,?,?,?,?,'pending',?) ON CONFLICT(finding_id,revision,channel) DO UPDATE SET
          payload=excluded.payload,status='pending',last_error=NULL,available_at=CASE WHEN notifications.last_error='${HELD}'
            THEN notifications.available_at ELSE MAX(notifications.available_at,excluded.available_at) END
          WHERE notifications.status='failed' AND notifications.last_error IN ('Notification policy no longer selects this destination','${HELD}')`,
          )
          .run(randomUUID(), assessment.id, revision, channel, payload, availableAt);
    });
  }
  /** Bounded local queue. Cursor is the stable (created_at, finding_id, revision) tuple. */
  reviews(
    options: {
      includeResolved?: boolean;
      limit?: number;
      after?: { created_at: number; finding_id: string; revision: number };
    } = {},
  ): AiReview[] {
    const limit = options.limit ?? 100;
    if (
      !Number.isSafeInteger(limit) ||
      limit < 1 ||
      limit > 1000 ||
      (options.includeResolved !== undefined && typeof options.includeResolved !== 'boolean')
    )
      throw new Error('Invalid review list options');
    const after = options.after;
    if (
      after &&
      (!Number.isSafeInteger(after.created_at) ||
        !Number.isSafeInteger(after.revision) ||
        after.revision < 1 ||
        typeof after.finding_id !== 'string' ||
        !after.finding_id.length)
    )
      throw new Error('Invalid review cursor');
    return this.#db
      .prepare(
        `SELECT r.*,h.payload FROM ai_reviews r JOIN finding_revisions h
      ON h.finding_id=r.finding_id AND h.revision=r.revision
      WHERE ${options.includeResolved ? '1' : "r.status IN ('pending','investigate')"}
      ${after ? 'AND (r.created_at,r.finding_id,r.revision) > (?,?,?)' : ''}
      ORDER BY r.created_at,r.finding_id,r.revision LIMIT ?`,
      )
      .all(...(after ? [after.created_at, after.finding_id, after.revision] : []), limit)
      .map((row) => ({
        finding_id: String(row.finding_id),
        revision: Number(row.revision),
        reason: row.reason as AiReview['reason'],
        status: row.status as AiReview['status'],
        created_at: Number(row.created_at),
        reviewed_at: row.reviewed_at === null ? null : Number(row.reviewed_at),
        reviewer: row.reviewer === null ? null : String(row.reviewer),
        note: row.note === null ? null : String(row.note),
        evidence: JSON.parse(String(row.evidence_refs)),
        assessment: JSON.parse(String(row.payload)),
      }));
  }
  reviewSummary(now = Date.now()): {
    pending: number;
    investigate: number;
    oldest_open_at: number | null;
    oldest_open_age_ms: number | null;
  } {
    if (!Number.isSafeInteger(now) || now < 0) throw new Error('Invalid review timestamp');
    const row = this.#db
      .prepare(
        `SELECT SUM(status='pending') AS pending,SUM(status='investigate') AS investigate,
      MIN(created_at) AS oldest FROM ai_reviews WHERE status IN ('pending','investigate')`,
      )
      .get()!;
    const oldest = row.oldest == null ? null : Number(row.oldest);
    return {
      pending: Number(row.pending ?? 0),
      investigate: Number(row.investigate ?? 0),
      oldest_open_at: oldest,
      oldest_open_age_ms: oldest === null ? null : Math.max(0, now - oldest),
    };
  }
  /** OS/private database access authenticates this local operation; reviewer is a declared label. */
  reviewFinding(
    id: string,
    revision: number,
    decision: { disposition: 'dismiss' | 'investigate'; reviewer: string; reason: string },
    now = Date.now(),
  ): void {
    const text = (value: unknown, max: number) =>
      typeof value === 'string' &&
      value.trim().length > 0 &&
      value.length <= max &&
      !/[\u0000-\u001f\u007f]/u.test(value);
    if (
      !text(id, 500) ||
      !Number.isSafeInteger(revision) ||
      revision < 1 ||
      !Number.isSafeInteger(now) ||
      now < 0 ||
      !decision ||
      !['dismiss', 'investigate'].includes(decision.disposition) ||
      !text(decision.reviewer, 200) ||
      !text(decision.reason, 2000)
    )
      throw new Error('Review requires a current revision, disposition, reviewer and bounded reason');
    this.#transaction(() => {
      const row = this.#db
        .prepare(
          `SELECT r.status,r.evidence_refs,f.revision AS current_revision,f.payload FROM ai_reviews r
        JOIN findings f ON f.id=r.finding_id WHERE r.finding_id=? AND r.revision=?`,
        )
        .get(id, revision);
      if (
        !row ||
        row.current_revision !== revision ||
        !['pending', 'investigate'].includes(String(row.status))
      )
        throw new Error('Review is stale or already resolved; read the current review queue');
      const finding = JSON.parse(String(row.payload)) as Assessment;
      if (finding.active === false || finding.withdrawn || finding.applicability === 'not_affected')
        throw new Error('Review is no longer current');
      const currentEvidence = this.#db
        .prepare(
          'SELECT source,id,content_hash FROM evidence WHERE id IN (SELECT value FROM json_each(?)) ORDER BY source,id',
        )
        .all(JSON.stringify(finding.evidence_ids))
        .map((item) => ({
          source: String(item.source),
          id: String(item.id),
          content_hash: String(item.content_hash),
        }));
      if (hash(currentEvidence) !== hash(JSON.parse(String(row.evidence_refs))))
        throw new Error('Review evidence is stale; wait for reassessment and read the current review queue');
      this.#db
        .prepare(
          'UPDATE ai_reviews SET status=?,reviewed_at=?,reviewer=?,note=? WHERE finding_id=? AND revision=?',
        )
        .run(
          decision.disposition === 'dismiss' ? 'dismissed' : 'investigate',
          now,
          decision.reviewer.trim(),
          decision.reason.trim(),
          id,
          revision,
        );
      if (decision.disposition === 'dismiss') {
        this.#db
          .prepare('UPDATE findings SET acknowledged_revision=? WHERE id=? AND revision=?')
          .run(revision, id, revision);
        this.#db
          .prepare(
            "UPDATE notifications SET status='failed',last_error='Finding acknowledged before delivery' WHERE finding_id=? AND revision=? AND status='pending'",
          )
          .run(id, revision);
      }
    });
  }
  findings(): Assessment[] {
    return this.#db
      .prepare('SELECT payload FROM findings ORDER BY id')
      .all()
      .map((r) => JSON.parse(String(r.payload)) as Assessment);
  }
  getFinding(id: string): Assessment | undefined {
    const row = this.#db.prepare('SELECT payload FROM findings WHERE id=?').get(id);
    return row ? (JSON.parse(String(row.payload)) as Assessment) : undefined;
  }
  controls(
    id: string,
    now = Date.now(),
  ):
    | {
        revision: number;
        acknowledged: boolean;
        acknowledged_revision: number | null;
        suppressed: boolean;
        suppressed_until: number | null;
        suppression_reason: string | null;
      }
    | undefined {
    const row = this.#db
      .prepare(
        'SELECT revision,acknowledged_revision,suppressed_until,suppression_reason FROM findings WHERE id=?',
      )
      .get(id);
    if (!row) return undefined;
    return {
      revision: Number(row.revision),
      acknowledged: row.acknowledged_revision === row.revision,
      acknowledged_revision: row.acknowledged_revision === null ? null : Number(row.acknowledged_revision),
      suppressed: Number(row.suppressed_until ?? 0) > now,
      suppressed_until: row.suppressed_until === null ? null : Number(row.suppressed_until),
      suppression_reason: row.suppression_reason === null ? null : String(row.suppression_reason),
    };
  }
  summary(): {
    active_findings: number;
    delivery_states: Record<string, number>;
    pending: number;
    next_pending_at: number | null;
  } {
    const states = Object.fromEntries(
      this.#db
        .prepare('SELECT status,COUNT(*) AS count FROM notifications GROUP BY status')
        .all()
        .map((row) => [String(row.status), Number(row.count)]),
    );
    const slackAt = Number(this.getMeta('delivery:slack:next_at') ?? 0);
    const next = this.#db
      .prepare(
        "SELECT MIN(MAX(available_at,CASE WHEN channel='slack' THEN ? ELSE 0 END)) AS next FROM notifications WHERE status='pending'",
      )
      .get(slackAt)?.next;
    const count = this.#db
      .prepare(
        "SELECT COUNT(*) AS count FROM findings WHERE COALESCE(json_extract(payload,'$.active'),1) != 0",
      )
      .get()?.count;
    return {
      active_findings: Number(count ?? 0),
      delivery_states: states,
      pending: states.pending ?? 0,
      next_pending_at: next == null ? null : Number(next),
    };
  }
  deliveryIssues(
    now = Date.now(),
    maxPendingAgeMs = 300_000,
    config?: Config,
  ): { failed: number; unknown: number; overdue_pending: number } {
    if (!Number.isSafeInteger(now) || !Number.isSafeInteger(maxPendingAgeMs) || maxPendingAgeMs < 0)
      throw new Error('Invalid delivery health time');
    const slackAt = Number(this.getMeta('delivery:slack:next_at') ?? 0);
    if (config)
      this.#db.function('__watch_delivery_selected', { deterministic: true }, (payload, channel) => {
        const current = JSON.parse(String(payload)) as Assessment;
        const decision = decide(current, config);
        return decision.action !== 'record' &&
          decision.channels.includes(String(channel) as Notification['channel'])
          ? 1
          : 0;
      });
    const row = this.#db
      .prepare(
        `SELECT
      SUM(CASE WHEN n.status='failed' AND COALESCE(n.last_error,'') NOT IN (
        'Notification policy no longer selects this destination', 'Notification urgency changed under the current policy',
        'Finding is no longer active', 'Superseded by a newer assessment', 'Finding acknowledged before delivery', '${HELD}') THEN 1 ELSE 0 END) AS failed,
      SUM(CASE WHEN n.status='unknown' THEN 1 ELSE 0 END) AS unknown,
      SUM(CASE WHEN n.status='pending' AND MAX(n.available_at,CASE WHEN n.channel='slack' THEN ? ELSE 0 END)<=? THEN 1 ELSE 0 END) AS overdue_pending
      FROM notifications n JOIN findings f ON f.id=n.finding_id
      WHERE n.status IN ('pending','unknown','failed') AND n.revision=f.revision AND COALESCE(json_extract(f.payload,'$.active'),1) != 0
      AND (f.acknowledged_revision IS NULL OR f.acknowledged_revision<>n.revision)
      AND (f.suppressed_until IS NULL OR f.suppressed_until<=?)
      ${config ? 'AND __watch_delivery_selected(f.payload,n.channel)=1' : ''}`,
      )
      .get(slackAt, now - maxPendingAgeMs, now);
    return {
      failed: Number(row?.failed ?? 0),
      unknown: Number(row?.unknown ?? 0),
      overdue_pending: Number(row?.overdue_pending ?? 0),
    };
  }
  history(
    id: string,
  ): { revision: number; assessment: Assessment; decision: Decision; recorded_at: number }[] {
    return this.#db
      .prepare(
        'SELECT revision,payload,decision,recorded_at FROM finding_revisions WHERE finding_id=? ORDER BY revision',
      )
      .all(id)
      .map((row) => ({
        revision: Number(row.revision),
        assessment: JSON.parse(String(row.payload)) as Assessment,
        decision: JSON.parse(String(row.decision)) as Decision,
        recorded_at: Number(row.recorded_at),
      }));
  }
  jobs(): Notification[] {
    return (this.#db.prepare('SELECT * FROM notifications ORDER BY available_at,id').all() as Row[]).map(
      notification,
    );
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  claimDue(now = Date.now(), excludedChannels: Notification['channel'][] = []): Notification | undefined {
    return this.#transaction(() => {
      const row = this.#db
        .prepare(
          `SELECT n.* FROM notifications n JOIN findings f ON f.id=n.finding_id
        WHERE n.status='pending' AND n.available_at<=? AND n.revision=f.revision
        AND (f.suppressed_until IS NULL OR f.suppressed_until<=?)
        AND (f.acknowledged_revision IS NULL OR f.acknowledged_revision<>n.revision)
        ${excludedChannels.length ? `AND n.channel NOT IN (${excludedChannels.map(() => '?').join(',')})` : ''}
        ORDER BY CASE WHEN json_valid(n.payload) THEN CASE WHEN json_extract(n.payload,'$.mode')='digest' THEN 1 ELSE 0 END ELSE 0 END,n.available_at,n.id LIMIT 1`,
        )
        .get(now, now, ...excludedChannels) as Row | undefined;
      if (!row) return undefined;
      this.#db
        .prepare("UPDATE notifications SET status='sending',attempts=attempts+1,last_error=NULL WHERE id=?")
        .run(String(row.id));
      return { ...notification(row), status: 'sending', attempts: Number(row.attempts) + 1 };
    });
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  claimAdditionalDigest(channel: Notification['channel'], now = Date.now(), limit = 4): Notification[] {
    if (!Number.isSafeInteger(limit) || limit < 0 || limit > 4)
      throw new Error('Digest batch limit must be 0–4 additional findings');
    return this.#transaction(() => {
      const rows = this.#db
        .prepare(
          `SELECT n.* FROM notifications n JOIN findings f ON f.id=n.finding_id
        WHERE n.status='pending' AND n.channel=? AND n.available_at<=? AND n.revision=f.revision
        AND CASE WHEN json_valid(n.payload) THEN json_extract(n.payload,'$.mode')='digest' ELSE 0 END
        AND (f.suppressed_until IS NULL OR f.suppressed_until<=?)
        AND (f.acknowledged_revision IS NULL OR f.acknowledged_revision<>n.revision)
        ORDER BY n.available_at,n.id LIMIT ?`,
        )
        .all(channel, now, now, limit) as Row[];
      for (const row of rows)
        this.#db
          .prepare("UPDATE notifications SET status='sending',attempts=attempts+1,last_error=NULL WHERE id=?")
          .run(String(row.id));
      return rows.map((row) => ({
        ...notification(row),
        status: 'sending',
        attempts: Number(row.attempts) + 1,
      }));
    });
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  completeJob(
    id: string,
    status: 'accepted' | 'unknown' | 'failed' | 'pending',
    nextAt: number,
    error?: string,
    acceptedAt?: number,
  ): void {
    if (
      acceptedAt !== undefined &&
      (status !== 'accepted' ||
        !Number.isSafeInteger(acceptedAt) ||
        acceptedAt <= 0 ||
        acceptedAt > 8_640_000_000_000_000)
    )
      throw new Error('Invalid notification acceptance time');
    const changed = this.#db
      .prepare(
        "UPDATE notifications SET status=?,available_at=?,last_error=?,accepted_at=? WHERE id=? AND status='sending'",
      )
      .run(status, nextAt, error ?? null, acceptedAt ?? null, id);
    if (Number(changed.changes) !== 1) throw new Error('Notification is not in flight');
  }
  /**
   * Persist one destination response for the whole claimed digest, including the shared receipt time.
   * @internal Used by the scan and delivery workers; not part of the public API.
   */
  completeBatch(
    ids: readonly string[],
    status: 'accepted' | 'unknown' | 'failed',
    nextAt: number,
    error?: string,
    acceptedAt?: number,
  ): void {
    if (ids.length < 1 || ids.length > 5) throw new Error('Invalid notification batch size');
    this.#transaction(() => {
      for (const id of ids) this.completeJob(id, status, nextAt, error, acceptedAt);
    });
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  deferJob(id: string, nextAt: number, reason = 'Waiting for destination rate limit'): void {
    const changed = this.#db
      .prepare(
        "UPDATE notifications SET status='pending',available_at=?,attempts=MAX(0,attempts-1),last_error=? WHERE id=? AND status='sending'",
      )
      .run(nextAt, reason, id);
    if (Number(changed.changes) !== 1) throw new Error('Notification is not in flight');
  }
  retryJob(id: string, now = Date.now()): void {
    this.#transaction(() => {
      const row = this.#db
        .prepare(
          `SELECT n.status,n.revision,f.revision AS current_revision,f.acknowledged_revision,f.suppressed_until
        FROM notifications n JOIN findings f ON f.id=n.finding_id WHERE n.id=?`,
        )
        .get(id);
      if (!row || !['failed', 'unknown'].includes(String(row.status)))
        throw new Error('Only failed or unknown deliveries can be manually retried');
      if (
        row.revision !== row.current_revision ||
        row.acknowledged_revision === row.revision ||
        Number(row.suppressed_until ?? 0) > now
      )
        throw new Error('Cannot retry a superseded, acknowledged or suppressed finding');
      this.#db
        .prepare(
          "UPDATE notifications SET status='pending',attempts=0,available_at=?,last_error='Manually queued after receipt verification' WHERE id=?",
        )
        .run(now, id);
    });
  }
  /**
   * Keep a finding's queued notifications from being sent until it is saved again. Saving the same
   * revision queues them again with their schedule; a new revision supersedes them.
   * @internal Used by the scan worker; not part of the public API.
   */
  holdPending(findingId: string): void {
    this.#db
      .prepare(
        `UPDATE notifications SET status='failed',last_error=? WHERE finding_id=? AND status='pending'`,
      )
      .run(HELD, findingId);
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  recoverSending(now = Date.now()): void {
    this.#db
      .prepare(
        "UPDATE notifications SET status='unknown',available_at=?,last_error='Delivery interrupted; receipt is unknown. Check the destination before retrying.' WHERE status='sending'",
      )
      .run(now);
  }
  /** The current revision number of a finding, or undefined when it does not exist. */
  revisionOf(id: string): number | undefined {
    const row = this.#db.prepare('SELECT revision FROM findings WHERE id=?').get(id) as Row | undefined;
    return row ? Number(row.revision) : undefined;
  }
  /**
   * A send whose result could not be recorded may have reached its destination: never resend it unasked.
   * @internal Used by the scan and delivery workers; not part of the public API.
   */
  markUncertain(ids: readonly string[], error: string): void {
    this.#transaction(() => {
      for (const id of ids)
        this.#db
          .prepare(
            "UPDATE notifications SET status='unknown',last_error=? WHERE id=? AND status IN ('pending','sending')",
          )
          .run(error, id);
    });
  }
  /** Acknowledge the current revision. Pass the revision that was read to refuse a newer, unseen one. */
  acknowledge(id: string, revision?: number): number {
    return this.#transaction(() => {
      const current = this.revisionOf(id);
      if (current === undefined) throw new Error('Finding not found');
      if (revision !== undefined && revision !== current)
        throw new Error(
          `Finding is now at revision ${current}, not ${revision}; read the current revision before acknowledging it`,
        );
      this.#db.prepare('UPDATE findings SET acknowledged_revision=revision WHERE id=?').run(id);
      this.#db
        .prepare(
          "UPDATE notifications SET status='failed',last_error='Finding acknowledged before delivery' WHERE finding_id=? AND status='pending'",
        )
        .run(id);
      return current;
    });
  }
  suppress(id: string, until: number, reason: string): void {
    if (!Number.isSafeInteger(until) || until <= Date.now() || !reason.trim())
      throw new Error('Suppression needs a future expiry and a reason');
    this.#transaction(() => {
      // A delivery held until an earlier expiry follows the new one, also when it is shorter.
      this.#db
        .prepare(
          `UPDATE notifications SET available_at=MAX(?,CASE WHEN available_at=(SELECT suppressed_until FROM findings WHERE id=?)
          THEN 0 ELSE available_at END) WHERE finding_id=? AND status='pending'`,
        )
        .run(until, id, id);
      if (
        !this.#db
          .prepare('UPDATE findings SET suppressed_until=?,suppression_reason=? WHERE id=?')
          .run(until, reason.trim(), id).changes
      )
        throw new Error('Finding not found');
    });
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  getMeta(key: string): string | undefined {
    return this.#db.prepare('SELECT value FROM metadata WHERE key=?').get(key)?.value as string | undefined;
  }
  /** @internal Runs reads and writes of metadata as one step: all of them are saved, or none. */
  atomically<T>(fn: () => T): T {
    return this.#transaction(fn);
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  setMeta(key: string, value: string, now = Date.now()): void {
    if (!Number.isSafeInteger(now) || now < 0) throw new Error('Invalid metadata timestamp');
    this.#db
      .prepare(
        'INSERT INTO metadata(key,value,updated_at) VALUES(?,?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value,updated_at=excluded.updated_at',
      )
      .run(key, value, now);
  }
  prune(policy: RetentionPolicy, now = Date.now(), apply = false): PruneReport {
    const limits = validateRetentionPolicy(policy);
    if (typeof apply !== 'boolean') throw new Error('Retention apply must be a boolean');
    if (!Number.isSafeInteger(now) || now < 0 || !Number.isFinite(new Date(now).getTime()))
      throw new Error('Invalid retention timestamp');
    const cutoff = (days: number | undefined) =>
      days === undefined ? 'NULL' : String(now - days * 86_400_000);
    const counts: PruneCounts = {
      analysis_cache: 0,
      evidence_history: 0,
      finding_history: 0,
      accepted_deliveries: 0,
      inactive_findings: 0,
      unreferenced_evidence: 0,
      assessment_bases: 0,
    };
    const deletions: { table: string; rows: number[] }[] = [];
    let remaining = limits.batch_size;
    let moreAvailable = false;
    const take = (
      table: string,
      select: string,
      parameters: string[],
      category: keyof PruneCounts,
    ): number[] => {
      const found = this.#db.prepare(`${select} LIMIT ?`).all(...parameters, remaining + 1);
      moreAvailable ||= found.length > remaining;
      const rows = found.slice(0, remaining).map((row) => Number(row.rowid));
      remaining -= rows.length;
      counts[category] += rows.length;
      deletions.push({ table, rows });
      return rows;
    };
    // Inactive means absent from the current assessment, not remediated. Uncertain or affected
    // findings stay protected until authoritative exclusion, withdrawal, or confirmed general news.
    const resolved = `COALESCE((NOT EXISTS (SELECT 1 FROM ai_reviews review WHERE review.finding_id=f.id) AND json_type(f.payload,'$.active')='false' AND (
      json_extract(f.payload,'$.category')='agent_tool' OR
      json_extract(f.payload,'$.applicability')='not_affected' OR json_type(f.payload,'$.withdrawn')='true' OR
      (json_extract(f.payload,'$.ai.status')='complete' AND json_extract(f.payload,'$.news_analysis.classification')='general_news' AND json_extract(f.payload,'$.news_analysis.impact')='not_applicable')
    ) AND NOT EXISTS (SELECT 1 FROM notifications pending WHERE pending.finding_id=f.id AND pending.status<>'accepted')),0)`;
    const inactive = `(${resolved}) AND f.updated_at < ${cutoff(limits.inactive_findings_days)}`;
    const protectedEvidence = `EXISTS(SELECT 1 FROM findings f JOIN json_each(f.payload,'$.evidence_ids') ids WHERE ids.value=r.id AND NOT (${resolved})) OR
      EXISTS(SELECT 1 FROM finding_revisions history JOIN findings f ON f.id=history.finding_id JOIN json_each(history.payload,'$.evidence_ids') ids WHERE ids.value=r.id AND NOT (${resolved}))`;
    this.#db.exec(apply ? 'BEGIN IMMEDIATE' : 'BEGIN');
    try {
      take(
        'metadata',
        `SELECT rowid FROM metadata WHERE key GLOB 'analysis:*' AND updated_at < ${cutoff(limits.analysis_cache_days)} ORDER BY updated_at,rowid`,
        [],
        'analysis_cache',
      );
      const receiptTime = 'COALESCE(n.accepted_at,n.available_at)';
      const accepted = take(
        'notifications',
        `SELECT n.rowid FROM notifications n JOIN findings f ON f.id=n.finding_id WHERE n.status='accepted' AND (${resolved}) AND
        (${receiptTime} < ${cutoff(limits.accepted_delivery_days)} OR ((${inactive}) AND ${receiptTime} < ${cutoff(limits.inactive_findings_days)})) ORDER BY ${receiptTime},n.rowid`,
        [],
        'accepted_deliveries',
      );
      const revisions = take(
        'finding_revisions',
        `SELECT r.rowid FROM finding_revisions r JOIN findings f ON f.id=r.finding_id WHERE (${resolved}) AND
        (r.recorded_at < ${cutoff(limits.finding_history_days)} OR ((${inactive}) AND r.recorded_at < ${cutoff(limits.inactive_findings_days)})) AND
        NOT EXISTS(SELECT 1 FROM notifications n WHERE n.finding_id=r.finding_id AND n.revision=r.revision AND n.rowid NOT IN(SELECT value FROM json_each(?))) ORDER BY r.recorded_at,r.rowid`,
        [JSON.stringify(accepted)],
        'finding_history',
      );
      const noRemainingAudit = `NOT EXISTS(SELECT 1 FROM notifications n WHERE n.finding_id=f.id AND n.rowid NOT IN(SELECT value FROM json_each(?))) AND
        NOT EXISTS(SELECT 1 FROM finding_revisions r WHERE r.finding_id=f.id AND r.rowid NOT IN(SELECT value FROM json_each(?)))`;
      const bases = take(
        'metadata',
        `SELECT m.rowid FROM metadata m JOIN findings f ON m.key='assessment-basis:'||f.id WHERE (${inactive}) AND ${noRemainingAudit} ORDER BY f.updated_at,m.rowid`,
        [JSON.stringify(accepted), JSON.stringify(revisions)],
        'assessment_bases',
      );
      const findings = take(
        'findings',
        `SELECT f.rowid FROM findings f WHERE (${inactive}) AND ${noRemainingAudit} AND
        NOT EXISTS(SELECT 1 FROM metadata m WHERE m.key='assessment-basis:'||f.id AND m.rowid NOT IN(SELECT value FROM json_each(?))) ORDER BY f.updated_at,f.rowid`,
        [JSON.stringify(accepted), JSON.stringify(revisions), JSON.stringify(bases)],
        'inactive_findings',
      );
      const unreferenced = `e.fetched_at < ${cutoff(limits.unreferenced_evidence_days)} AND
        NOT EXISTS(SELECT 1 FROM findings f JOIN json_each(f.payload,'$.evidence_ids') ids WHERE ids.value=e.id AND f.rowid NOT IN(SELECT value FROM json_each(?))) AND
        NOT EXISTS(SELECT 1 FROM finding_revisions r JOIN json_each(r.payload,'$.evidence_ids') ids WHERE ids.value=e.id AND r.rowid NOT IN(SELECT value FROM json_each(?)))`;
      const history = take(
        'evidence_revisions',
        `SELECT r.rowid FROM evidence_revisions r LEFT JOIN evidence e ON e.source=r.source AND e.id=r.id WHERE
        NOT (${protectedEvidence}) AND (
          (r.recorded_at < ${cutoff(limits.evidence_history_days)} AND (e.id IS NULL OR (e.content_hash IS NOT NULL AND e.content_hash<>r.content_hash))) OR
          (r.recorded_at < ${cutoff(limits.unreferenced_evidence_days)} AND (${unreferenced}))
        ) ORDER BY r.recorded_at,r.rowid`,
        [JSON.stringify(findings), JSON.stringify(revisions)],
        'evidence_history',
      );
      take(
        'evidence',
        `SELECT e.rowid FROM evidence e WHERE (${unreferenced}) AND
        NOT EXISTS(SELECT 1 FROM evidence_revisions r WHERE r.source=e.source AND r.id=e.id AND r.rowid NOT IN(SELECT value FROM json_each(?))) ORDER BY e.fetched_at,e.rowid`,
        [JSON.stringify(findings), JSON.stringify(revisions), JSON.stringify(history)],
        'unreferenced_evidence',
      );
      if (apply)
        for (const { table, rows } of deletions)
          if (rows.length)
            this.#db
              .prepare(`DELETE FROM ${table} WHERE rowid IN (SELECT value FROM json_each(?))`)
              .run(JSON.stringify(rows));
      this.#db.exec('COMMIT');
      return {
        applied: apply,
        planned_at: new Date(now).toISOString(),
        counts,
        total: limits.batch_size - remaining,
        more_available: moreAvailable,
      };
    } catch (error) {
      this.#db.exec('ROLLBACK');
      throw error;
    }
  }
  /** @internal Used by the scan and delivery workers; not part of the public API. */
  reserveBudget(
    day: string,
    maxRequests: number,
    maxTokens: number,
    maxUsd: number | undefined,
    tokens: number,
    usd: number | undefined,
  ): boolean {
    if (
      !/^\d{4}-\d{2}-\d{2}$/.test(day) ||
      ![maxRequests, maxTokens, tokens].every((n) => Number.isSafeInteger(n) && n >= 0) ||
      (usd !== undefined && (!Number.isFinite(usd) || usd < 0)) ||
      (maxUsd !== undefined && (!Number.isFinite(maxUsd) || maxUsd < 0))
    )
      throw new Error('Invalid model budget');
    return this.#transaction(() => {
      const previous = this.#db.prepare('SELECT * FROM budgets WHERE day=?').get(day);
      const requests = Number(previous?.requests ?? 0) + 1;
      const totalTokens = Number(previous?.tokens ?? 0) + tokens;
      const unpriced = Number(this.getMeta(`unpriced:${day}`) ?? 0);
      if (maxUsd !== undefined && (usd === undefined || unpriced > 0)) return false;
      const totalUsd = Number(previous?.usd ?? 0) + (usd ?? 0);
      if (
        !Number.isFinite(totalUsd) ||
        requests > maxRequests ||
        totalTokens > maxTokens ||
        (maxUsd !== undefined && totalUsd > maxUsd)
      )
        return false;
      this.#db
        .prepare(
          'INSERT INTO budgets(day,requests,tokens,usd) VALUES(?,?,?,?) ON CONFLICT(day) DO UPDATE SET requests=excluded.requests,tokens=excluded.tokens,usd=excluded.usd',
        )
        .run(day, requests, totalTokens, totalUsd);
      if (usd === undefined) this.setMeta(`unpriced:${day}`, String(unpriced + 1));
      return true;
    });
  }
  budgets(): {
    day: string;
    requests: number;
    tokens: number;
    usd: number | null;
    known_usd?: number;
    unpriced_requests?: number;
  }[] {
    return this.#db
      .prepare('SELECT * FROM budgets ORDER BY day')
      .all()
      .map((r) => {
        const unpriced = Number(this.getMeta(`unpriced:${String(r.day)}`) ?? 0);
        return {
          day: String(r.day),
          requests: Number(r.requests),
          tokens: Number(r.tokens),
          usd: unpriced ? null : Number(r.usd),
          ...(unpriced ? { known_usd: Number(r.usd), unpriced_requests: unpriced } : {}),
        };
      });
  }
  /**
   * Write a snapshot and publish it at `path`. When `verify` is given it checks the snapshot first,
   * and a snapshot that fails is removed instead of being left at the destination.
   */
  async backup(path: string, verify?: (snapshot: string) => Promise<void>): Promise<void> {
    const destination = resolve(path);
    if (existsSync(destination)) throw new Error('Backup destination already exists');
    mkdirSync(dirname(destination), { recursive: true, mode: 0o700 });
    const temporary = mkdtempSync(join(dirname(destination), '.security-watch-backup-'));
    const snapshot = join(temporary, 'snapshot.db');
    try {
      privateFile(snapshot);
      await sqliteBackup(this.#db, snapshot);
      if (verify) await verify(snapshot);
      // Publish a complete snapshot atomically, and never overwrite a file that appeared during backup.
      linkSync(snapshot, destination);
    } finally {
      rmSync(temporary, { recursive: true, force: true });
    }
  }
}

export const readPilotReport = Store.readPilotReport;
