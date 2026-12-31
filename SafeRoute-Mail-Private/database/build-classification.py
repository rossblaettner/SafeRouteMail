"""Build a one-time repair from the same PHP source as the live writer. Use on unified logs only."""
import subprocess, os, json
from pathlib import Path
base=Path(__file__).resolve().parent
catalog=json.loads(subprocess.check_output([os.environ.get('PHP','php'),'-r',
 'require $argv[1]; echo json_encode(LOG_EVENTS);',str(base.parent/'solution/private/log-events.php')]))
def literal(text):
    assert text.replace('_','').isalnum() and text.isascii()
    return "'"+text+"'"
rows=',\n'.join('('+','.join(map(literal,[code,*fields]))+')' for code,fields in catalog.items())
(base/'repair-log-labels.sql').write_text("""-- Optional maintenance on a backup-tested copy of the unified log.
-- Run with writers paused. No schema changes persist. Valid severity and legacy identities are preserved.
CREATE TEMPORARY TABLE sr_log_map (
 code VARCHAR(80) CHARACTER SET ascii COLLATE ascii_bin PRIMARY KEY,
 source_name VARCHAR(32) NOT NULL,
 default_level VARCHAR(12) NOT NULL
);
INSERT INTO sr_log_map VALUES
"""+rows+""";
START TRANSACTION;
UPDATE forwarder_log AS l JOIN sr_log_map AS m ON m.code=l.event_code
 SET l.log_level=IF(COALESCE(l.log_level,'') IN ('','unclassified'),m.default_level,l.log_level),
     l.subsystem=IF(l.legacy_id IS NULL AND COALESCE(l.subsystem,'') IN ('','unclassified'),m.source_name,l.subsystem)
 WHERE COALESCE(l.log_level,'') IN ('','unclassified')
    OR (l.legacy_id IS NULL AND COALESCE(l.subsystem,'') IN ('','unclassified'));
SELECT ROW_COUNT() AS repaired_entries;
COMMIT;
SELECT event_code,COUNT(*) AS needs_manual_review FROM forwarder_log
 WHERE COALESCE(log_level,'') IN ('','unclassified') OR COALESCE(subsystem,'') IN ('','unclassified')
 GROUP BY event_code;
DROP TEMPORARY TABLE sr_log_map;
""")
