package com.cyberthreat.service;

import com.cyberthreat.entity.AnalysisRun;
import com.cyberthreat.entity.Detection;
import com.cyberthreat.entity.TrainedModel;
import com.lowagie.text.*;
import com.lowagie.text.pdf.PdfPCell;
import com.lowagie.text.pdf.PdfPTable;
import com.lowagie.text.pdf.PdfWriter;
import org.springframework.stereotype.Service;

import java.awt.Color;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.time.format.DateTimeFormatter;
import java.util.List;

/** Generates downloadable detection reports (PDF and CSV). */
@Service
public class ReportService {

    private static final Color NAVY = new Color(15, 23, 42);
    private static final Color BLUE = new Color(37, 99, 235);
    private static final Color LIGHT = new Color(241, 245, 249);
    private static final Color RED = new Color(220, 38, 38);
    private static final Color ORANGE = new Color(234, 88, 12);
    private static final Color AMBER = new Color(202, 138, 4);
    private static final DateTimeFormatter FMT = DateTimeFormatter.ofPattern("dd MMM yyyy, HH:mm");

    private final DetectionService detectionService;
    private final ModelService modelService;

    public ReportService(DetectionService detectionService, ModelService modelService) {
        this.detectionService = detectionService;
        this.modelService = modelService;
    }

    public byte[] csv(AnalysisRun run) {
        StringBuilder sb = new StringBuilder(
                "line,timestamp,source_ip,protocol,request_size,duration,dest_port,failed_logins,ann_class,"
                        + "ann_confidence,threat_probability,threat_score,prediction,attack_type,severity,evidence,actual_label\n");
        for (Detection d : detectionService.allDetections(run)) {
            sb.append(d.getLineNumber()).append(',').append(nz(d.getTimestamp())).append(',').append(d.getSourceIp())
                    .append(',').append(d.getProtocol()).append(',').append(fmt(d.getRequestSize())).append(',')
                    .append(fmt(d.getDuration())).append(',').append(d.getDestPort() == null ? "" : d.getDestPort())
                    .append(',').append(d.getFailedLogins()).append(',').append(d.getAnnClass()).append(',')
                    .append(String.format("%.4f", d.getAnnConfidence())).append(',')
                    .append(String.format("%.4f", d.getThreatProbability())).append(',')
                    .append(String.format("%.1f", d.getThreatScore())).append(',')
                    .append(d.isMalicious() ? "MALICIOUS" : "NORMAL").append(',').append(d.getAttackType()).append(',')
                    .append(d.getSeverity()).append(",\"").append(nz(d.getEvidence())).append("\",")
                    .append(nz(d.getActualLabel())).append('\n');
        }
        return sb.toString().getBytes(StandardCharsets.UTF_8);
    }

    public byte[] pdf(AnalysisRun run, String analysedBy) {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        Document doc = new Document(PageSize.A4, 36, 36, 40, 40);
        PdfWriter.getInstance(doc, out);
        doc.open();

        Font title = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 18, NAVY);
        Font h2 = FontFactory.getFont(FontFactory.HELVETICA_BOLD, 12, BLUE);
        Font body = FontFactory.getFont(FontFactory.HELVETICA, 9, Color.DARK_GRAY);
        Font small = FontFactory.getFont(FontFactory.HELVETICA, 8, Color.GRAY);

        doc.add(new Paragraph("Cyber Threat Detection Report", title));
        doc.add(new Paragraph("ANN + Event Profiles + Bayesian Inference", small));
        doc.add(new Paragraph(" "));

        PdfPTable info = table(new float[]{1.3f, 2f, 1.3f, 2f});
        kv(info, "Log file", run.getFileName());
        kv(info, "Analysed on", run.getCreatedAt().format(FMT));
        kv(info, "Model", run.getModelName());
        kv(info, "Processing time", run.getProcessingMillis() + " ms");
        kv(info, "Analysed by", analysedBy);
        kv(info, "Duplicates removed", String.valueOf(run.getDuplicatesRemoved()));
        doc.add(info);

        doc.add(section("Threat Summary", h2));
        PdfPTable sum = table(new float[]{1, 1, 1, 1, 1, 1});
        for (String h : new String[]{"Total Events", "Normal", "Malicious", "High", "Medium", "Low"}) header(sum, h);
        for (int v : new int[]{run.getTotalEvents(), run.getNormalCount(), run.getMaliciousCount(), run.getHighCount(),
                run.getMediumCount(), run.getLowCount()}) cell(sum, String.valueOf(v), body);
        doc.add(sum);

        doc.add(section("Attack Categories", h2));
        PdfPTable cat = table(new float[]{1, 1, 1, 1, 1});
        for (String h : new String[]{"DoS/DDoS", "Malware", "Phishing", "Suspicious/Unknown", "Alerts Generated"})
            header(cat, h);
        for (int v : new int[]{run.getDosCount(), run.getMalwareCount(), run.getPhishingCount(),
                run.getSuspiciousCount(), run.getAlertsGenerated()}) cell(cat, String.valueOf(v), body);
        doc.add(cat);

        TrainedModel tm = modelService.activeModel().filter(m -> m.getId().equals(run.getModelId())).orElse(null);
        if (tm != null) {
            doc.add(section("Model Evaluation (" + tm.getName() + ")", h2));
            PdfPTable mt = table(new float[]{1, 1, 1, 1, 1});
            for (String h : new String[]{"Accuracy", "Precision", "Recall", "F1 Score", "AUC"}) header(mt, h);
            for (double v : new double[]{tm.getAccuracy(), tm.getPrecisionScore(), tm.getRecall(), tm.getF1(), tm.getAuc()})
                cell(mt, String.format("%.2f%%", v * 100), body);
            doc.add(mt);
        }

        List<Object[]> attackers = detectionService.topAttackers(run);
        if (!attackers.isEmpty()) {
            doc.add(section("Top Attacking Source IPs", h2));
            PdfPTable at = table(new float[]{3, 1});
            header(at, "Source IP");
            header(at, "Malicious Events");
            for (Object[] o : attackers) {
                cell(at, String.valueOf(o[0]), body);
                cell(at, String.valueOf(o[1]), body);
            }
            doc.add(at);
        }

        List<Detection> top = detectionService.topThreats(run);
        if (!top.isEmpty()) {
            doc.add(section("Highest-Risk Events", h2));
            PdfPTable t = table(new float[]{0.6f, 1.6f, 1.6f, 0.9f, 1.1f, 1.4f, 1.1f, 0.9f});
            for (String h : new String[]{"Line", "Timestamp", "Source IP", "Protocol", "Size (B)", "Attack Type",
                    "Threat Prob.", "Severity"}) header(t, h);
            for (Detection d : top) {
                cell(t, String.valueOf(d.getLineNumber()), body);
                cell(t, nz(d.getTimestamp()), body);
                cell(t, d.getSourceIp(), body);
                cell(t, d.getProtocol(), body);
                cell(t, fmt(d.getRequestSize()), body);
                cell(t, d.getAttackType(), body);
                cell(t, String.format("%.1f%%", d.getThreatProbability() * 100), body);
                PdfPCell sev = new PdfPCell(new Phrase(d.getSeverity(),
                        FontFactory.getFont(FontFactory.HELVETICA_BOLD, 8, Color.WHITE)));
                sev.setBackgroundColor(switch (d.getSeverity()) {
                    case "HIGH" -> RED;
                    case "MEDIUM" -> ORANGE;
                    default -> AMBER;
                });
                sev.setPadding(4);
                t.addCell(sev);
            }
            doc.add(t);
        }
        doc.add(new Paragraph(" "));
        doc.add(new Paragraph("Severity: HIGH = threat score >= 85, MEDIUM = 65-85, LOW = below 65. Threat score = "
                + "Bayesian posterior probability x attack impact factor.", small));
        doc.close();
        return out.toByteArray();
    }

    private static Paragraph section(String text, Font f) {
        Paragraph p = new Paragraph(text, f);
        p.setSpacingBefore(14);
        p.setSpacingAfter(6);
        return p;
    }

    private static PdfPTable table(float[] widths) {
        PdfPTable t = new PdfPTable(widths);
        t.setWidthPercentage(100);
        return t;
    }

    private static void header(PdfPTable t, String text) {
        PdfPCell c = new PdfPCell(new Phrase(text, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 8, Color.WHITE)));
        c.setBackgroundColor(NAVY);
        c.setPadding(5);
        t.addCell(c);
    }

    private static void cell(PdfPTable t, String text, Font f) {
        PdfPCell c = new PdfPCell(new Phrase(text, f));
        c.setPadding(4);
        t.addCell(c);
    }

    private static void kv(PdfPTable t, String k, String v) {
        PdfPCell a = new PdfPCell(new Phrase(k, FontFactory.getFont(FontFactory.HELVETICA_BOLD, 9, NAVY)));
        a.setBackgroundColor(LIGHT);
        a.setPadding(5);
        t.addCell(a);
        cell(t, v, FontFactory.getFont(FontFactory.HELVETICA, 9, Color.DARK_GRAY));
    }

    private static String nz(String s) {
        return s == null ? "" : s;
    }

    private static String fmt(double v) {
        return v == Math.floor(v) ? String.valueOf((long) v) : String.format("%.2f", v);
    }
}
