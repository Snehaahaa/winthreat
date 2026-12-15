-- Hunting queries over the normalized `events` table (SQLite). Run: sqlite3 data/events.db < sql/hunting_queries.sql

-- 1. Which parent -> child process pairs are rare? (pairs seen on <= 2 events, attack vs benign)
SELECT dataset, parent_image, image, COUNT(*) AS n
FROM events
WHERE event_id = 1 AND parent_image IS NOT NULL
GROUP BY dataset, parent_image, image
HAVING n <= 2
ORDER BY n, dataset
LIMIT 20;

-- 2. Processes launched from user-writable locations, ranked by how many distinct samples they appear in
SELECT image, COUNT(DISTINCT source_file) AS samples, COUNT(*) AS events
FROM events
WHERE dataset = 'attack' AND event_id = 1
  AND (lower(image) LIKE '%\temp\%' OR lower(image) LIKE '%\programdata\%' OR lower(image) LIKE '%\users\public\%')
GROUP BY image
ORDER BY samples DESC
LIMIT 15;

-- 3. Command lines that carry a long base64-looking blob (window function: rank by length within each sample)
SELECT source_file, length(command_line) AS len, substr(command_line, 1, 120) AS cmd,
       RANK() OVER (PARTITION BY source_file ORDER BY length(command_line) DESC) AS rnk
FROM events
WHERE dataset = 'attack' AND event_id = 1 AND command_line GLOB '*[A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=][A-Za-z0-9+/=]*'
  AND length(command_line) > 300
ORDER BY len DESC
LIMIT 10;

-- 4. Per-sample "first seen" process chain: self-join a child to its parent's own parent
SELECT a.source_file, g.parent_image AS grandparent, a.parent_image AS parent, a.image AS child
FROM events a
JOIN events g ON g.source_file = a.source_file AND g.event_id = 1 AND g.image = a.parent_image
WHERE a.dataset = 'attack' AND a.event_id = 1 AND g.parent_image IS NOT NULL
  AND lower(a.image) LIKE '%powershell.exe'
LIMIT 10;
