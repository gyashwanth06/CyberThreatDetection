package com.cyberthreat.service;

import com.cyberthreat.dto.EventProfile;
import com.cyberthreat.dto.PreprocessResult;
import com.cyberthreat.entity.LogRecord;
import com.cyberthreat.ml.BayesianThreatNetwork.Evidence;
import org.springframework.stereotype.Service;

import java.util.*;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Module 2 - Event Profiling and Data Preprocessing.
 *
 * <pre>
 *  Raw log -> Event Profile -> Cleaning (duplicates, missing values) -> Encoding (one-hot)
 *          -> Feature extraction -> Standardisation (in the model) -> ANN input
 * </pre>
 */
@Service
public class EventProfileService {

    public static final String[] PROTOCOLS = {"TCP", "UDP", "ICMP", "HTTP", "HTTPS", "DNS", "FTP", "SSH", "SMTP",
            "TELNET", "OTHER"};

    /** Ports frequently associated with malware, backdoors and botnet C&amp;C channels. */
    public static final Set<Integer> RISKY_PORTS = Set.of(1337, 31337, 4444, 5555, 6666, 6667, 12345, 27374, 9001,
            2323, 1080);

    public static final List<String> FEATURE_NAMES;

    static {
        List<String> f = new ArrayList<>(List.of(
                "log_request_size", "log_duration", "log_throughput", "log_src_events_per_min",
                "log_src_distinct_ports", "log_failed_logins", "hour_sin", "hour_cos", "is_private_ip",
                "risky_port", "port_well_known", "port_registered", "port_dynamic"));
        for (String p : PROTOCOLS) f.add("proto_" + p);
        FEATURE_NAMES = Collections.unmodifiableList(f);
    }

    private static final Pattern HOUR_MIN = Pattern.compile("(\\d{1,2}):(\\d{2})");

    /** Builds cleaned event profiles from the valid records of a log file. */
    public PreprocessResult buildProfiles(List<LogRecord> records) {
        PreprocessResult result = new PreprocessResult();
        result.setRecordsRead(records.size());

        // 1. Cleaning - skip invalid records and remove exact duplicates
        List<LogRecord> clean = new ArrayList<>();
        Set<String> seen = new HashSet<>();
        int invalid = 0, duplicates = 0;
        for (LogRecord r : records) {
            if (!r.isValid()) {
                invalid++;
                continue;
            }
            String key = r.getTimestamp() + "|" + r.getSourceIp() + "|" + r.getProtocol() + "|" + r.getRequestSize()
                    + "|" + r.getDuration() + "|" + r.getDestPort() + "|" + r.getFailedLogins();
            if (!seen.add(key)) {
                duplicates++;
                continue;
            }
            clean.add(r);
        }
        result.setInvalidSkipped(invalid);
        result.setDuplicatesRemoved(duplicates);

        // 2. Medians used to impute missing numeric values
        double medSize = median(clean.stream().map(LogRecord::getRequestSize).filter(Objects::nonNull).toList(), 500);
        double medDur = median(clean.stream().map(LogRecord::getDuration).filter(Objects::nonNull).toList(), 50);
        result.setMedianRequestSize(medSize);
        result.setMedianDuration(medDur);

        Map<String, Integer> missing = result.getMissingByField();
        for (String f : List.of("timestamp", "protocol", "request_size", "duration", "dest_port", "failed_logins"))
            missing.put(f, 0);

        // 3. Event profile extraction
        List<EventProfile> profiles = result.getProfiles();
        int imputed = 0;
        for (LogRecord r : clean) {
            EventProfile p = new EventProfile();
            p.setLineNumber(r.getLineNumber());
            p.setTimestamp(r.getTimestamp());
            p.setSourceIp(r.getSourceIp());
            p.setPrivateIp(isPrivate(r.getSourceIp()));
            p.setLabel(r.getLabel());

            if (r.getTimestamp() == null) {
                missing.merge("timestamp", 1, Integer::sum);
                p.addImputed("timestamp");
                p.setMinuteKey("?");
            } else {
                Matcher m = HOUR_MIN.matcher(r.getTimestamp());
                if (m.find()) {
                    p.setHour(Integer.parseInt(m.group(1)) % 24);
                    p.setMinuteKey(r.getTimestamp().substring(0, m.end()));
                } else {
                    p.setMinuteKey("?");
                }
            }
            if (r.getProtocol() == null) {
                missing.merge("protocol", 1, Integer::sum);
                p.addImputed("protocol");
                imputed++;
                p.setProtocol("OTHER");
            } else {
                p.setProtocol(normaliseProtocol(r.getProtocol()));
            }
            if (r.getRequestSize() == null) {
                missing.merge("request_size", 1, Integer::sum);
                p.addImputed("request_size");
                imputed++;
                p.setRequestSize(medSize);
            } else {
                p.setRequestSize(r.getRequestSize());
            }
            if (r.getDuration() == null) {
                missing.merge("duration", 1, Integer::sum);
                p.addImputed("duration");
                imputed++;
                p.setDuration(medDur);
            } else {
                p.setDuration(r.getDuration());
            }
            if (r.getDestPort() == null) missing.merge("dest_port", 1, Integer::sum);
            p.setDestPort(r.getDestPort());
            if (r.getFailedLogins() == null) missing.merge("failed_logins", 1, Integer::sum);
            p.setFailedLogins(r.getFailedLogins() == null ? 0 : r.getFailedLogins());
            profiles.add(p);
            result.getProtocolCounts().merge(p.getProtocol(), 1, Integer::sum);
        }
        result.setMissingValuesImputed(imputed);

        // 4. Behavioural aggregates per source IP and minute
        Map<String, Integer> counts = new HashMap<>();
        Map<String, Set<Integer>> ports = new HashMap<>();
        for (EventProfile p : profiles) {
            String k = p.getSourceIp() + "@" + p.getMinuteKey();
            counts.merge(k, 1, Integer::sum);
            if (p.getDestPort() != null) ports.computeIfAbsent(k, x -> new HashSet<>()).add(p.getDestPort());
        }
        for (EventProfile p : profiles) {
            String k = p.getSourceIp() + "@" + p.getMinuteKey();
            p.setSrcEventsPerMinute(counts.get(k));
            p.setSrcDistinctPorts(Math.max(1, ports.getOrDefault(k, Set.of()).size()));
        }
        return result;
    }

    /** Converts an event profile into the numeric feature vector consumed by the ANN (before scaling). */
    public double[] toFeatures(EventProfile p) {
        double[] x = new double[FEATURE_NAMES.size()];
        x[0] = Math.log1p(p.getRequestSize());
        x[1] = Math.log1p(p.getDuration());
        x[2] = Math.log1p(p.getRequestSize() / (p.getDuration() + 1.0));
        x[3] = Math.log1p(p.getSrcEventsPerMinute());
        x[4] = Math.log1p(p.getSrcDistinctPorts());
        x[5] = Math.log1p(p.getFailedLogins());
        if (p.getHour() >= 0) {
            x[6] = Math.sin(2 * Math.PI * p.getHour() / 24.0);
            x[7] = Math.cos(2 * Math.PI * p.getHour() / 24.0);
        }
        x[8] = p.isPrivateIp() ? 1 : 0;
        Integer port = p.getDestPort();
        if (port != null) {
            x[9] = RISKY_PORTS.contains(port) ? 1 : 0;
            x[10] = port < 1024 ? 1 : 0;
            x[11] = port >= 1024 && port <= 49151 ? 1 : 0;
            x[12] = port > 49151 ? 1 : 0;
        }
        int pi = Arrays.asList(PROTOCOLS).indexOf(p.getProtocol());
        x[13 + (pi < 0 ? PROTOCOLS.length - 1 : pi)] = 1; // one-hot encoding of the protocol
        return x;
    }

    /** Observable evidence used by the Bayesian network. Order matches {@link Evidence}. */
    public boolean[] evidence(EventProfile p) {
        int h = p.getHour();
        return new boolean[]{
                p.getSrcEventsPerMinute() >= 20,
                p.getSrcDistinctPorts() >= 10,
                p.getRequestSize() >= 5000,
                p.getDestPort() != null && RISKY_PORTS.contains(p.getDestPort()),
                p.getFailedLogins() >= 3,
                h >= 0 && (h >= 22 || h < 6),
                !p.isPrivateIp(),
                p.getDuration() >= 5000
        };
    }

    public List<String> evidenceTitles(boolean[] e) {
        List<String> r = new ArrayList<>();
        Evidence[] all = Evidence.values();
        for (int i = 0; i < e.length; i++) if (e[i]) r.add(all[i].getTitle());
        return r;
    }

    public static String normaliseProtocol(String raw) {
        String s = raw.trim().toUpperCase();
        for (String p : PROTOCOLS) if (p.equals(s)) return p;
        return switch (s) {
            case "TLS", "SSL" -> "HTTPS";
            case "SFTP", "FTPS" -> "FTP";
            case "SMTPS", "IMAP", "POP3" -> "SMTP";
            case "ICMPV6" -> "ICMP";
            default -> "OTHER";
        };
    }

    public static boolean isPrivate(String ip) {
        if (ip == null) return false;
        if (ip.startsWith("10.") || ip.startsWith("192.168.") || ip.startsWith("127.")) return true;
        if (ip.startsWith("172.")) {
            try {
                int second = Integer.parseInt(ip.split("\\.")[1]);
                return second >= 16 && second <= 31;
            } catch (Exception e) {
                return false;
            }
        }
        return ip.startsWith("fe80") || ip.startsWith("fc") || ip.startsWith("fd") || ip.equals("::1");
    }

    private static double median(List<Double> values, double fallback) {
        if (values.isEmpty()) return fallback;
        List<Double> s = new ArrayList<>(values);
        Collections.sort(s);
        int n = s.size();
        return n % 2 == 1 ? s.get(n / 2) : (s.get(n / 2 - 1) + s.get(n / 2)) / 2.0;
    }
}
