package com.cyberthreat.service;

import com.cyberthreat.ml.ThreatClass;
import org.springframework.stereotype.Component;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Random;

/**
 * Generates realistic synthetic network-security event logs (labelled or unlabelled) for
 * training the ANN and for demonstrating the system. Each attack family follows the
 * behaviour described in intrusion-detection literature:
 * <ul>
 *   <li>Normal - business-hour web / DNS / mail traffic, mostly from internal hosts</li>
 *   <li>DoS/DDoS - bursts of 20-60 events per minute from one source, floods of large or tiny packets</li>
 *   <li>Malware - long-lived C&amp;C connections, backdoor ports, off-hours beaconing, DNS tunnelling</li>
 *   <li>Phishing - external senders over HTTP/HTTPS/SMTP with medium-size payloads</li>
 *   <li>Suspicious - port scans, brute-force logins and unknown protocols</li>
 * </ul>
 */
@Component
public class DatasetGenerator {

    public static final String HEADER = "timestamp,ip,protocol,request_size,duration,dest_port,failed_logins";

    private record Event(int second, String ip, String protocol, long size, long duration, Integer port,
                         int failed, ThreatClass label) {
    }

    /**
     * @param rows       approximate number of rows to generate
     * @param labeled    whether to append a label column
     * @param invalidRows number of deliberately malformed rows (to demonstrate validation)
     */
    public List<String> generate(int rows, long seed, boolean labeled, int invalidRows, String date) {
        Random r = new Random(seed);
        List<Event> events = new ArrayList<>();
        double[] share = {0.60, 0.13, 0.09, 0.08, 0.10};
        int[] target = new int[5];
        for (int i = 0; i < 5; i++) target[i] = (int) Math.round(rows * share[i]);
        int[] made = new int[5];
        boolean progress = true;
        while (progress) {
            progress = false;
            for (ThreatClass c : ThreatClass.values()) {
                int ci = c.ordinal();
                if (made[ci] >= target[ci]) continue;
                List<Event> ep = episode(c, r);
                for (Event e : ep) {
                    if (made[ci] >= target[ci]) break;
                    events.add(e);
                    made[ci]++;
                }
                progress = true;
            }
        }
        events.sort(Comparator.comparingInt(Event::second));

        List<String> lines = new ArrayList<>();
        lines.add(labeled ? HEADER + ",label" : HEADER);
        for (Event e : events) {
            ThreatClass label = e.label();
            if (labeled && r.nextDouble() < 0.015) label = ThreatClass.values()[r.nextInt(5)]; // label noise
            StringBuilder sb = new StringBuilder();
            sb.append(date).append(' ').append(time(e.second())).append(',')
                    .append(e.ip()).append(',').append(e.protocol()).append(',')
                    .append(e.size()).append(',').append(e.duration()).append(',')
                    .append(e.port() == null ? "" : e.port()).append(',').append(e.failed());
            if (labeled) sb.append(',').append(label.name());
            lines.add(sb.toString());
        }
        // insert malformed rows to demonstrate validation
        String[] broken = {
                "%s,192.168.1.300,TCP,450,20,80,0", "%s,,HTTP,1200,80,80,0", "%s,10.0.0.7,TCP,abc,20,443,0",
                "%s,10.0.0.9,UDP,512,-5,53,0", "not-a-time,192.168.1.10,TCP,300,12,80,0",
                "%s,172.16.0.4,HTTP,800,30,99999,0", "%s,192.168.1.45", "%s,hello-world,DNS,90,4,53,0",
                "%s,10.1.1.1,T@P!,100,10,80,0", "%s,192.168.2.20,HTTPS,,,,"};
        for (int i = 0; i < invalidRows && lines.size() > 2; i++) {
            String ts = date + " " + time(r.nextInt(86400));
            String row = String.format(broken[i % broken.length].replace("%s", "%1$s"), ts);
            lines.add(1 + r.nextInt(lines.size() - 1), row);
        }
        return lines;
    }

    private List<Event> episode(ThreatClass c, Random r) {
        List<Event> list = new ArrayList<>();
        switch (c) {
            case NORMAL -> {
                double v = r.nextDouble();
                if (v < 0.035) { // busy client loading a web application: many fast, normal-sized requests
                    int start = minuteStart(r, workHour(r, 0.9));
                    String ip = r.nextDouble() < 0.7 ? privateIp(r) : publicIp(r);
                    int n = 18 + r.nextInt(20);
                    for (int i = 0; i < n; i++)
                        list.add(new Event(start + r.nextInt(60), ip, r.nextDouble() < 0.8 ? "HTTPS" : "HTTP",
                                clamp((long) Math.exp(6.8 + 0.6 * r.nextGaussian()), 200, 4500),
                                5 + r.nextInt(200), r.nextBoolean() ? 443 : 80, 0, c));
                    return list;
                }
                if (v < 0.10) { // scheduled night-time backup / software update: long, large transfers
                    int start = minuteStart(r, new int[]{23, 0, 1, 2, 3}[r.nextInt(5)]);
                    String ip = privateIp(r);
                    String proto = pick(r, new String[]{"HTTPS", "SSH", "FTP", "TCP"}, new double[]{40, 30, 15, 15});
                    Integer port = switch (proto) {
                        case "HTTPS" -> 443;
                        case "SSH" -> 22;
                        case "FTP" -> 21;
                        default -> 873;
                    };
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++)
                        list.add(new Event(start + r.nextInt(60), ip, proto, 5000 + r.nextInt(60000),
                                3000 + r.nextInt(50000), port, 0, c));
                    return list;
                }
                int start = minuteStart(r, workHour(r, 0.85));
                String ip = r.nextDouble() < 0.85 ? privateIp(r) : publicIp(r);
                int n = 1 + r.nextInt(4);
                for (int i = 0; i < n; i++) {
                    String proto = pick(r, new String[]{"HTTPS", "HTTP", "DNS", "TCP", "UDP", "SMTP", "SSH", "FTP"},
                            new double[]{35, 25, 15, 10, 5, 5, 3, 2});
                    Integer port = switch (proto) {
                        case "HTTPS" -> 443;
                        case "HTTP" -> r.nextDouble() < 0.8 ? 80 : 8080;
                        case "DNS" -> 53;
                        case "SMTP" -> r.nextBoolean() ? 25 : 587;
                        case "SSH" -> 22;
                        case "FTP" -> 21;
                        case "UDP" -> r.nextBoolean() ? 123 : 53;
                        default -> new int[]{443, 3306, 8080, 5432, 8443}[r.nextInt(5)];
                    };
                    long size = clamp((long) Math.exp(6.4 + 0.8 * r.nextGaussian()), 60, 4800);
                    if (proto.equals("DNS")) size = 60 + r.nextInt(200);
                    long dur = clamp((long) Math.exp(4.2 + 0.9 * r.nextGaussian()), 1, 3000);
                    int failed = r.nextDouble() < 0.03 ? 1 : 0;
                    list.add(new Event(start + r.nextInt(60), ip, proto, size, dur, port, failed, c));
                }
            }
            case DOS_DDOS -> {
                int start = minuteStart(r, r.nextInt(24));
                int sources = r.nextDouble() < 0.5 ? 1 : 2 + r.nextInt(3);
                boolean flood = r.nextBoolean();
                String proto = pick(r, new String[]{"TCP", "UDP", "ICMP", "HTTP"}, new double[]{40, 30, 20, 10});
                Integer port = switch (proto) {
                    case "ICMP" -> null;
                    case "UDP" -> r.nextBoolean() ? 53 : 123;
                    case "HTTP" -> 80;
                    default -> r.nextBoolean() ? 80 : 443;
                };
                for (int s = 0; s < sources; s++) {
                    String ip = r.nextDouble() < 0.85 ? publicIp(r) : privateIp(r);
                    int n = 20 + r.nextInt(41);
                    for (int i = 0; i < n; i++) {
                        long size = flood ? 4000 + r.nextInt(61000) : 40 + r.nextInt(90);
                        long dur = flood ? 1 + r.nextInt(40) : r.nextInt(6);
                        list.add(new Event(start + r.nextInt(60), ip, proto, size, dur, port, 0, c));
                    }
                }
            }
            case MALWARE -> {
                int hour = r.nextDouble() < 0.6 ? new int[]{22, 23, 0, 1, 2, 3, 4, 5}[r.nextInt(8)] : r.nextInt(24);
                int start = minuteStart(r, hour);
                String ip = r.nextDouble() < 0.7 ? privateIp(r) : publicIp(r);
                int n = 1 + r.nextInt(3);
                for (int i = 0; i < n; i++) {
                    String proto = pick(r, new String[]{"TCP", "HTTP", "HTTPS", "DNS", "FTP"},
                            new double[]{50, 12, 13, 15, 10});
                    Integer port;
                    long size;
                    if (proto.equals("DNS")) {
                        port = 53;
                        size = 1500 + r.nextInt(3000); // DNS tunnelling
                    } else {
                        port = r.nextDouble() < 0.7
                                ? new int[]{4444, 6667, 1337, 31337, 5555, 12345, 9001, 6666}[r.nextInt(8)]
                                : new int[]{443, 8080, 21}[r.nextInt(3)];
                        size = 1000 + r.nextInt(19000);
                    }
                    long dur = 2000 + r.nextInt(58000);
                    list.add(new Event(start + r.nextInt(60), ip, proto, size, dur, port, 0, c));
                }
            }
            case PHISHING -> {
                int start = minuteStart(r, workHour(r, 0.75));
                String ip = r.nextDouble() < 0.9 ? publicIp(r) : privateIp(r);
                int n = 1 + r.nextInt(2);
                for (int i = 0; i < n; i++) {
                    String proto = pick(r, new String[]{"HTTP", "HTTPS", "SMTP"}, new double[]{40, 30, 30});
                    Integer port = switch (proto) {
                        case "HTTP" -> 80;
                        case "HTTPS" -> 443;
                        default -> r.nextBoolean() ? 25 : 587;
                    };
                    long size = 1500 + r.nextInt(7500);
                    long dur = 200 + r.nextInt(2800);
                    int failed = r.nextDouble() < 0.4 ? 1 + r.nextInt(2) : 0;
                    list.add(new Event(start + r.nextInt(60), ip, proto, size, dur, port, failed, c));
                }
            }
            case SUSPICIOUS -> {
                int start = minuteStart(r, r.nextInt(24));
                String ip = r.nextDouble() < 0.75 ? publicIp(r) : privateIp(r);
                double v = r.nextDouble();
                if (v < 0.4) { // port scan
                    int n = 12 + r.nextInt(30);
                    for (int i = 0; i < n; i++)
                        list.add(new Event(start + r.nextInt(60), ip, "TCP", 40 + r.nextInt(60), r.nextInt(4),
                                1 + r.nextInt(10000), 0, c));
                } else if (v < 0.8) { // brute force
                    String proto = pick(r, new String[]{"SSH", "FTP", "TELNET", "TCP"}, new double[]{50, 20, 20, 10});
                    Integer port = switch (proto) {
                        case "SSH" -> 22;
                        case "FTP" -> 21;
                        case "TELNET" -> 23;
                        default -> 3389;
                    };
                    int n = 3 + r.nextInt(8);
                    for (int i = 0; i < n; i++)
                        list.add(new Event(start + r.nextInt(60), ip, proto, 100 + r.nextInt(500),
                                50 + r.nextInt(750), port, 3 + r.nextInt(23), c));
                } else { // unknown / anomalous protocol
                    int n = 1 + r.nextInt(3);
                    for (int i = 0; i < n; i++)
                        list.add(new Event(start + r.nextInt(60), ip, r.nextBoolean() ? "OTHER" : "TELNET",
                                200 + r.nextInt(6000), 10 + r.nextInt(9000), 49152 + r.nextInt(16000),
                                r.nextInt(3), c));
                }
            }
        }
        return list;
    }

    private static int workHour(Random r, double p) {
        return r.nextDouble() < p ? 8 + r.nextInt(12) : r.nextInt(24);
    }

    private static int minuteStart(Random r, int hour) {
        return hour * 3600 + r.nextInt(60) * 60;
    }

    private static String time(int sec) {
        sec = Math.min(sec, 86399);
        return String.format("%02d:%02d:%02d", sec / 3600, (sec / 60) % 60, sec % 60);
    }

    private static long clamp(long v, long lo, long hi) {
        return Math.max(lo, Math.min(hi, v));
    }

    private static String privateIp(Random r) {
        return r.nextBoolean() ? "192.168." + (1 + r.nextInt(3)) + "." + (2 + r.nextInt(250))
                : "10.0." + r.nextInt(5) + "." + (2 + r.nextInt(250));
    }

    private static String publicIp(Random r) {
        int[] firsts = {23, 45, 61, 77, 89, 103, 117, 141, 156, 178, 185, 196, 203, 212};
        return firsts[r.nextInt(firsts.length)] + "." + r.nextInt(256) + "." + r.nextInt(256) + "." + (1 + r.nextInt(254));
    }

    private static String pick(Random r, String[] items, double[] weights) {
        double total = 0;
        for (double w : weights) total += w;
        double x = r.nextDouble() * total;
        for (int i = 0; i < items.length; i++) {
            x -= weights[i];
            if (x <= 0) return items[i];
        }
        return items[items.length - 1];
    }
}
