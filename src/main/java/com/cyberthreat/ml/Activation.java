package com.cyberthreat.ml;

/** Activation functions used by the neural network. */
public final class Activation {

    private Activation() {
    }

    /** ReLU(z) = max(0, z) - used in hidden layers. */
    public static double[] relu(double[] z) {
        double[] a = new double[z.length];
        for (int i = 0; i < z.length; i++) a[i] = Math.max(0, z[i]);
        return a;
    }

    /** Sigmoid(z) = 1 / (1 + e^-z). */
    public static double sigmoid(double z) {
        return 1.0 / (1.0 + Math.exp(-z));
    }

    /** Softmax(z)_k = e^(z_k) / sum_j e^(z_j) - numerically stable version, used in the output layer. */
    public static double[] softmax(double[] z) {
        double max = Double.NEGATIVE_INFINITY;
        for (double v : z) max = Math.max(max, v);
        double sum = 0;
        double[] e = new double[z.length];
        for (int i = 0; i < z.length; i++) {
            e[i] = Math.exp(z[i] - max);
            sum += e[i];
        }
        for (int i = 0; i < z.length; i++) e[i] /= sum;
        return e;
    }

    public static int argmax(double[] v) {
        int best = 0;
        for (int i = 1; i < v.length; i++) if (v[i] > v[best]) best = i;
        return best;
    }
}
