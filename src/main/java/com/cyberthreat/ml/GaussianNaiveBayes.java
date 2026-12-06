package com.cyberthreat.ml;

/** Baseline classifier: Gaussian Naive Bayes. Used only to compare against the ANN. */
public class GaussianNaiveBayes {

    private double[] prior;
    private double[][] mean, var;

    public void fit(double[][] X, int[] y, int classes) {
        int d = X[0].length;
        prior = new double[classes];
        mean = new double[classes][d];
        var = new double[classes][d];
        int[] count = new int[classes];
        for (int i = 0; i < X.length; i++) {
            count[y[i]]++;
            for (int j = 0; j < d; j++) mean[y[i]][j] += X[i][j];
        }
        for (int c = 0; c < classes; c++)
            for (int j = 0; j < d; j++) mean[c][j] /= Math.max(1, count[c]);
        for (int i = 0; i < X.length; i++)
            for (int j = 0; j < d; j++) var[y[i]][j] += Math.pow(X[i][j] - mean[y[i]][j], 2);
        for (int c = 0; c < classes; c++) {
            prior[c] = (count[c] + 1.0) / (X.length + classes);
            for (int j = 0; j < d; j++) var[c][j] = var[c][j] / Math.max(1, count[c]) + 1e-2;
        }
    }

    public double[] predictProba(double[] x) {
        double[] logp = new double[prior.length];
        for (int c = 0; c < prior.length; c++) {
            double s = Math.log(prior[c]);
            for (int j = 0; j < x.length; j++)
                s += -0.5 * Math.log(2 * Math.PI * var[c][j]) - Math.pow(x[j] - mean[c][j], 2) / (2 * var[c][j]);
            logp[c] = s;
        }
        return Activation.softmax(logp);
    }
}
