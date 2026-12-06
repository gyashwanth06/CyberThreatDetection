package com.cyberthreat.ml;

/** Z-score standardisation: x' = (x - mean) / std, fitted on the training data only. */
public class StandardScaler {

    private double[] mean;
    private double[] std;

    public void fit(double[][] X) {
        int d = X[0].length;
        mean = new double[d];
        std = new double[d];
        for (double[] row : X) for (int j = 0; j < d; j++) mean[j] += row[j];
        for (int j = 0; j < d; j++) mean[j] /= X.length;
        for (double[] row : X) for (int j = 0; j < d; j++) std[j] += Math.pow(row[j] - mean[j], 2);
        for (int j = 0; j < d; j++) {
            std[j] = Math.sqrt(std[j] / X.length);
            if (std[j] < 1e-9) std[j] = 1.0; // constant feature
        }
    }

    public double[] transform(double[] x) {
        double[] r = new double[x.length];
        for (int j = 0; j < x.length; j++) r[j] = (x[j] - mean[j]) / std[j];
        return r;
    }

    public double[][] transform(double[][] X) {
        double[][] r = new double[X.length][];
        for (int i = 0; i < X.length; i++) r[i] = transform(X[i]);
        return r;
    }

    public double[] getMean() { return mean; }
    public void setMean(double[] mean) { this.mean = mean; }
    public double[] getStd() { return std; }
    public void setStd(double[] std) { this.std = std; }
}
