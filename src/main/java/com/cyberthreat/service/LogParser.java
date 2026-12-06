package com.cyberthreat.service;

import com.cyberthreat.entity.LogRecord;
import com.cyberthreat.ml.ThreatClass;
import org.springframework.stereotype.Component;

import java.io.BufferedReader;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.regex.Pattern;

/**
 * Reads and validates .csv / .txt network-security logs (Module 1).
 *
 * <p>Expected columns (header row optional, case-insensitive, common aliases accepted):
 * {@code timestamp, ip, protocol, request_size, duration [, dest_port] [, failed_logins] [, label]}.
 * The delimiter (comma, tab, semicolon, pipe or whitespace) is detected automatically.
 */
@Component
public class LogParser {

    public static final String[] COLUMNS = {"timestamp", "ip", "protocol", "request_size", "duration",
            "dest_port", "failed_logins", "label"};

    private static final Map<String, String> ALIASES = new HashMap<>();

    static {
        alias("timestamp", "timestamp", "time", "datetime", "date_time", "ts", "event_time");
        alias("ip", "ip", "source_ip", "src_ip", "ip_address", "src", "source", "sourceip", "client_ip");
        alias("protocol", "protocol", "proto");
        alias("request_size", "request_size", "size", "bytes", "packet_size", "length", "requestsize", "req_size");
        alias("duration", "duration", "time_taken", "latency", "duration_ms", "elapsed");
        alias("dest_port", "dest_port", "port", "dst_port", "destination_port", "dport");
        alias("failed_logins", "failed_logins", "failed_login", "login_failures", "failures");
        alias("label", "label", "class", "attack_type", "category", "attack", "target");
    }

    private static void alias(String column, String... names) {
        for (String n : names) ALIASES.put(n, column);
    }

    private static final Pattern IPV4 = Pattern.compile(
            "^((25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)\\.){3}(25[0-5]|2[0-4]\\d|1\\d\\d|[1-9]?\\d)$");
    private static final Pattern IPV6 = Pattern.compile("^[0-9a-fA-F:]{2,39}$");
    private static final Pattern TIME = Pattern.compile("\\d{1,2}:\\d{2}");
    private static final Pattern PROTOCOL = Pattern.compile("^[A-Za-z][A-Za-z0-9_-]{0,14}$");

    public static class ParseResult {
        public final List<LogRecord> records = new ArrayList<>();
        public int total, valid, invalid;
        public boolean labeled;
        public List<String> columns = new ArrayList<>();
        public String delimiterName;
    }

    public ParseResult parse(InputStream in, String fileName, int maxRecords) throws IOException {
        ParseResult result = new ParseResult();
        BufferedReader reader = new BufferedReader(new InputStreamReader(in, StandardCharsets.UTF_8));
        String line;
        int lineNo = 0;
        String delimiter = null;
        Map<String, Integer> index = null;
        int labeledRows = 0;

        while ((line = reader.readLine()) != null) {
            lineNo++;
            if (lineNo == 1 && line.startsWith("﻿")) line = line.substring(1); // UTF-8 BOM
            String trimmed = line.trim();
            if (trimmed.isEmpty() || trimmed.startsWith("#")) continue;

            if (delimiter == null) {
                delimiter = detectDelimiter(trimmed);
                result.delimiterName = switch (delimiter) {
                    case "," -> "Comma";
                    case "\t" -> "Tab";
                    case ";" -> "Semicolon";
                    case "\\|" -> "Pipe";
                    default -> "Whitespace";
                };
                String[] first = split(trimmed, delimiter);
                index = headerIndex(first);
                if (index != null) {
                    for (String c : COLUMNS) if (index.containsKey(c)) result.columns.add(c);
                    if (!index.containsKey("ip")) {
                        throw new IllegalArgumentException("Header does not contain an IP address column");
                    }
                    continue;
                }
                index = new HashMap<>(); // no header: positional columns
                for (int i = 0; i < COLUMNS.length; i++) index.put(COLUMNS[i], i);
                for (int i = 0; i < Math.min(first.length, COLUMNS.length); i++) result.columns.add(COLUMNS[i]);
            }

            if (result.total >= maxRecords) break;
            LogRecord r = parseLine(split(trimmed, delimiter), index, lineNo);
            result.records.add(r);
            result.total++;
            if (r.isValid()) {
                result.valid++;
                if (ThreatClass.fromLabel(r.getLabel()) != null) labeledRows++;
            } else {
                result.invalid++;
            }
        }
        result.labeled = result.valid > 0 && labeledRows >= result.valid * 0.5;
        return result;
    }

    private LogRecord parseLine(String[] t, Map<String, Integer> index, int lineNo) {
        LogRecord r = new LogRecord();
        r.setLineNumber(lineNo);
        r.setValid(true);
        int required = 0;
        for (String c : new String[]{"timestamp", "ip", "protocol", "request_size", "duration"}) {
            if (index.containsKey(c)) required = Math.max(required, index.get(c) + 1);
        }
        if (t.length < required) {
            return invalid(r, "Missing columns (found " + t.length + ")");
        }

        String ts = get(t, index, "timestamp");
        String ip = get(t, index, "ip");
        String proto = get(t, index, "protocol");
        r.setTimestamp(cut(ts, 40));
        r.setSourceIp(cut(ip, 45));
        r.setProtocol(proto == null ? null : cut(proto.toUpperCase(), 15));
        r.setLabel(cut(get(t, index, "label"), 30));

        if (ip == null) return invalid(r, "Missing IP address");
        if (!IPV4.matcher(ip).matches() && !(ip.contains(":") && IPV6.matcher(ip).matches()))
            return invalid(r, "Invalid IP address '" + cut(ip, 40) + "'");
        if (ts != null && !TIME.matcher(ts).find()) return invalid(r, "Invalid timestamp '" + cut(ts, 30) + "'");
        if (proto != null && !PROTOCOL.matcher(proto).matches())
            return invalid(r, "Invalid protocol '" + cut(proto, 20) + "'");

        try {
            r.setRequestSize(number(get(t, index, "request_size"), "request size"));
            r.setDuration(number(get(t, index, "duration"), "duration"));
            Double port = number(get(t, index, "dest_port"), "port");
            if (port != null) {
                if (port > 65535 || port != Math.floor(port)) throw new IllegalArgumentException("Invalid port");
                r.setDestPort(port.intValue());
            }
            Double fl = number(get(t, index, "failed_logins"), "failed logins");
            if (fl != null) r.setFailedLogins(fl.intValue());
        } catch (IllegalArgumentException e) {
            return invalid(r, e.getMessage());
        }
        if (r.getRequestSize() == null && r.getDuration() == null && proto == null)
            return invalid(r, "Record has no event attributes");
        return r;
    }

    private static Double number(String s, String field) {
        if (s == null) return null;
        try {
            double v = Double.parseDouble(s);
            if (v < 0 || Double.isNaN(v) || Double.isInfinite(v))
                throw new IllegalArgumentException("Negative " + field);
            return v;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("Invalid " + field + " '" + cut(s, 20) + "'");
        }
    }

    private static LogRecord invalid(LogRecord r, String msg) {
        r.setValid(false);
        r.setErrorMessage(cut(msg, 255));
        return r;
    }

    private static String get(String[] t, Map<String, Integer> index, String col) {
        Integer i = index.get(col);
        if (i == null || i >= t.length) return null;
        String v = t[i].trim();
        if (v.startsWith("\"") && v.endsWith("\"") && v.length() >= 2) v = v.substring(1, v.length() - 1).trim();
        if (v.isEmpty() || v.equalsIgnoreCase("null") || v.equalsIgnoreCase("na") || v.equals("-")
                || v.equalsIgnoreCase("nan")) return null;
        return v;
    }

    private static String cut(String s, int max) {
        return s == null || s.length() <= max ? s : s.substring(0, max);
    }

    /** Returns column index map if the line is a header, otherwise null. */
    private static Map<String, Integer> headerIndex(String[] tokens) {
        Map<String, Integer> idx = new HashMap<>();
        for (int i = 0; i < tokens.length; i++) {
            String k = tokens[i].trim().replace("\"", "").toLowerCase().replace(' ', '_').replace('-', '_');
            String col = ALIASES.get(k);
            if (col != null && !idx.containsKey(col)) idx.put(col, i);
        }
        return idx.size() >= 2 ? idx : null;
    }

    private static String detectDelimiter(String line) {
        String[] candidates = {",", "\t", ";", "|"};
        String best = null;
        int bestCount = 0;
        for (String c : candidates) {
            int count = line.split(Pattern.quote(c), -1).length - 1;
            if (count > bestCount) {
                bestCount = count;
                best = c;
            }
        }
        if (best == null) return "\\s+";
        return best.equals("|") ? "\\|" : best;
    }

    private static String[] split(String line, String delimiter) {
        return line.split(delimiter, -1);
    }
}
