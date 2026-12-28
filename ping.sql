WITH RECURSIVE
input AS (
    SELECT hex(:packet) AS h, length(:packet) AS n
    WHERE typeof(:packet)='blob'
        AND length(:packet) BETWEEN 28 AND 1500
),
offsets(i) AS (
    SELECT 0 FROM input
    UNION ALL
    SELECT i+1
    FROM offsets, input
    WHERE i+1<n
),
octets AS MATERIALIZED (
    SELECT i,
        16*(instr('0123456789ABCDEF', substr(h, 2*i+1, 1))-1)
        + (instr('0123456789ABCDEF', substr(h, 2*i+2, 1))-1) AS b
    FROM offsets, input
),
header AS MATERIALIZED (
    SELECT
        (SELECT b FROM octets WHERE i=0)>>4 AS version,
        ((SELECT b FROM octets WHERE i=0)&15)*4 AS header_length,
        (SELECT b FROM octets WHERE i=2)*256
            + (SELECT b FROM octets WHERE i=3) AS total_length,
        (SELECT b FROM octets WHERE i=6)*256
            + (SELECT b FROM octets WHERE i=7) AS fragment,
        (SELECT b FROM octets WHERE i=8) AS ttl,
        (SELECT b FROM octets WHERE i=9) AS protocol,
        substr(h, 25, 8) AS source,
        substr(h, 33, 8) AS destination
    FROM input
),
eligible AS MATERIALIZED (
    SELECT h, n, source, destination
    FROM input, header
    WHERE version=4
        AND header_length=20
        AND total_length=n
        AND (fragment & 49151)=0
        AND ttl>0
        AND protocol=1
        AND destination=hex(:address)
        AND (SELECT b FROM octets WHERE i=20)=8
        AND (SELECT b FROM octets WHERE i=21)=0
),
words AS (
    SELECT
        CASE WHEN a.i<20 THEN 'ip' ELSE 'icmp' END AS section,
        a.b*256+coalesce(b.b, 0) AS word
    FROM octets a
    LEFT JOIN octets b ON b.i=a.i+1
    CROSS JOIN eligible
    WHERE a.i%2=0
),
folded(section, n) AS (
    SELECT section, sum(word)
    FROM words
    GROUP BY section
    UNION ALL
    SELECT section, (n&65535)+(n>>16)
    FROM folded
    WHERE n>65535
),
checksums AS MATERIALIZED (
    SELECT
        (SELECT n FROM folded WHERE section='ip' AND n<=65535) AS ip_sum,
        (SELECT n FROM folded WHERE section='icmp' AND n<=65535) AS icmp_sum
),
draft AS MATERIALIZED (
    SELECT printf('4500%04X0000400040010000', n)
        || destination
        || source
        || '00000000'
        || substr(h, 49) AS h
    FROM eligible, checksums
    WHERE ip_sum=65535 AND icmp_sum=65535
),
reply_offsets(i) AS (
    SELECT 0 FROM draft
    UNION ALL
    SELECT i+1
    FROM reply_offsets, draft
    WHERE i+1<length(h)/2
),
reply_octets AS MATERIALIZED (
    SELECT i,
        16*(instr('0123456789ABCDEF', substr(h, 2*i+1, 1))-1)
        + (instr('0123456789ABCDEF', substr(h, 2*i+2, 1))-1) AS b
    FROM reply_offsets, draft
),
reply_words AS (
    SELECT
        CASE WHEN a.i<20 THEN 'ip' ELSE 'icmp' END AS section,
        a.b*256+coalesce(b.b, 0) AS word
    FROM reply_octets a
    LEFT JOIN reply_octets b ON b.i=a.i+1
    WHERE a.i%2=0
),
reply_folded(section, n) AS (
    SELECT section, sum(word)
    FROM reply_words
    GROUP BY section
    UNION ALL
    SELECT section, (n&65535)+(n>>16)
    FROM reply_folded
    WHERE n>65535
),
reply_checksums AS MATERIALIZED (
    SELECT
        (SELECT (~n)&65535 FROM reply_folded
            WHERE section='ip' AND n<=65535) AS ip_checksum,
        (SELECT (~n)&65535 FROM reply_folded
            WHERE section='icmp' AND n<=65535) AS icmp_checksum
)
SELECT substr(h, 1, 20)
    || printf('%04X', ip_checksum)
    || substr(h, 25, 20)
    || printf('%04X', icmp_checksum)
    || substr(h, 49) AS reply
FROM draft, reply_checksums;
