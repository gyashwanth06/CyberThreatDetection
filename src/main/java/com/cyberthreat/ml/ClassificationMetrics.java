package com.cyberthreat.ml;

import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;

/**
 * Evaluation metrics: accuracy, macro precision / recall / F1, confusion matrix and
 * one-vs-rest macro AUC-ROC (computed with the Mann-Whitney rank statistic).
 */
public class ClassificationMetrics {

    private double accuracy;
    private double precision;
    private double recall;
    private double f1;
    private double auc;
    private int[][] confusion;
    private List<ClassReport> perClass = new ArrayList<>();

    public static ClassificationMetrics compute(int[] yTrue, double[][] proba, int classes, String[] names) {
        ClassificationMetrics m = new ClassificationMetrics();
        int n = yTrue.length;
        m.confusion = new int[classes][classes];
        int correct = 0;
        for (int i = 0; i < n; i++) {
            int p = Activation.argmax(proba[i]);
            m.confusion[yTrue[i]][p]++;
            if (p == yTrue[i]) correct++;
        }
        m.accuracy = (double) correct / n;
        double sp = 0, sr = 0, sf = 0, sa = 0;
        int present = 0;
        for (int c = 0; c < classes; c++) {
            int tp = m.confusion[c][c], fp = 0, fn = 0, support = 0;
            for (int k = 0; k < classes; k++) {
                if (k != c) {
                    fp += m.confusion[k][c];
                    fn += m.confusion[c][k];
                }
                support += m.confusion[c][k];
            }
            double prec = tp + fp == 0 ? 0 : (double) tp / (tp + fp);
            double rec = tp + fn == 0 ? 0 : (double) tp / (tp + fn);
            double f = prec + rec == 0 ? 0 : 2 * prec * rec / (prec + rec);
            double a = aucOneVsRest(yTrue, proba, c);
            m.perClass.add(new ClassReport(names[c], prec, rec, f, a, support));
            if (support > 0) {
                sp += prec;
                sr += rec;
                sf += f;
                sa += a;
                present++;
            }
        }
        present = Math.max(1, present);
        m.precision = sp / present;
        m.recall = sr / present;
        m.f1 = sf / present;
        m.auc = sa / present;
        return m;
    }

    /** AUC = probability that a random positive is scored higher than a random negative. */
    static double aucOneVsRest(int[] y, double[][] proba, int c) {
        int n = y.length;
        Integer[] order = new Integer[n];
        for (int i = 0; i < n; i++) order[i] = i;
        Arrays.sort(order, (a, b) -> Double.compare(proba[a][c], proba[b][c]));
        double[] rank = new double[n];
        for (int i = 0; i < n; ) {
            int j = i;
            while (j + 1 < n && proba[order[j + 1]][c] == proba[order[i]][c]) j++;
            double r = (i + j) / 2.0 + 1;
            for (int k = i; k <= j; k++) rank[order[k]] = r;
            i = j + 1;
        }
        long pos = 0;
        double sumPos = 0;
        for (int i = 0; i < n; i++) {
            if (y[i] == c) {
                pos++;
                sumPos += rank[i];
            }
        }
        long neg = n - pos;
        if (pos == 0 || neg == 0) return 0;
        return (sumPos - pos * (pos + 1) / 2.0) / ((double) pos * neg);
    }

    public static class ClassReport {
        private String name;
        private double precision, recall, f1, auc;
        private int support;

        public ClassReport() {
        }

        public ClassReport(String name, double precision, double recall, double f1, double auc, int support) {
            this.name = name;
            this.precision = precision;
            this.recall = recall;
            this.f1 = f1;
            this.auc = auc;
            this.support = support;
        }

        public String getName() { return name; }
        public void setName(String name) { this.name = name; }
        public double getPrecision() { return precision; }
        public void setPrecision(double precision) { this.precision = precision; }
        public double getRecall() { return recall; }
        public void setRecall(double recall) { this.recall = recall; }
        public double getF1() { return f1; }
        public void setF1(double f1) { this.f1 = f1; }
        public double getAuc() { return auc; }
        public void setAuc(double auc) { this.auc = auc; }
        public int getSupport() { return support; }
        public void setSupport(int support) { this.support = support; }
    }

    public double getAccuracy() { return accuracy; }
    public void setAccuracy(double accuracy) { this.accuracy = accuracy; }
    public double getPrecision() { return precision; }
    public void setPrecision(double precision) { this.precision = precision; }
    public double getRecall() { return recall; }
    public void setRecall(double recall) { this.recall = recall; }
    public double getF1() { return f1; }
    public void setF1(double f1) { this.f1 = f1; }
    public double getAuc() { return auc; }
    public void setAuc(double auc) { this.auc = auc; }
    public int[][] getConfusion() { return confusion; }
    public void setConfusion(int[][] confusion) { this.confusion = confusion; }
    public List<ClassReport> getPerClass() { return perClass; }
    public void setPerClass(List<ClassReport> perClass) { this.perClass = perClass; }
}
