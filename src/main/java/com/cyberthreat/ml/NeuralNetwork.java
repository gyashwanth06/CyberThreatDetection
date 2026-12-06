package com.cyberthreat.ml;

import java.util.ArrayList;
import java.util.List;
import java.util.Random;

/**
 * Feed-forward Artificial Neural Network (Multi-Layer Perceptron) implemented from scratch.
 *
 * <pre>
 *   Input layer  (event-profile features)
 *        |
 *   Hidden layer 1 (ReLU)
 *        |
 *   Hidden layer 2 (ReLU)
 *        |
 *   Output layer  (Softmax -> class probabilities)
 * </pre>
 *
 * Training uses back-propagation with categorical cross-entropy loss, mini-batch gradient
 * descent and the Adam optimiser. Weights are initialised with He initialisation.
 */
public class NeuralNetwork {

    /** Number of neurons in each layer, e.g. [24, 64, 32, 5]. */
    private int[] layerSizes;
    /** weights[l][j][i] = weight from neuron i of layer l to neuron j of layer l+1. */
    private double[][][] weights;
    /** biases[l][j] = bias of neuron j of layer l+1. */
    private double[][] biases;

    // Adam optimiser state (not persisted)
    private transient double[][][] mW, vW;
    private transient double[][] mB, vB;
    private transient long adamStep;

    public NeuralNetwork() {
    }

    public NeuralNetwork(int[] layerSizes, long seed) {
        this.layerSizes = layerSizes.clone();
        Random rnd = new Random(seed);
        int L = layerSizes.length - 1;
        weights = new double[L][][];
        biases = new double[L][];
        for (int l = 0; l < L; l++) {
            int in = layerSizes[l], out = layerSizes[l + 1];
            double std = Math.sqrt(2.0 / in); // He initialisation for ReLU
            weights[l] = new double[out][in];
            biases[l] = new double[out];
            for (int j = 0; j < out; j++)
                for (int i = 0; i < in; i++)
                    weights[l][j][i] = rnd.nextGaussian() * std;
        }
    }

    /** Forward pass returning the activations of every layer (index 0 = input). */
    private double[][] forwardAll(double[] x) {
        int L = weights.length;
        double[][] a = new double[L + 1][];
        a[0] = x;
        for (int l = 0; l < L; l++) {
            double[][] W = weights[l];
            double[] z = new double[W.length];
            for (int j = 0; j < W.length; j++) {
                double s = biases[l][j];
                double[] row = W[j];
                double[] prev = a[l];
                for (int i = 0; i < row.length; i++) s += row[i] * prev[i];
                z[j] = s;
            }
            a[l + 1] = (l == L - 1) ? Activation.softmax(z) : Activation.relu(z);
        }
        return a;
    }

    /** Returns the softmax probability of each class for one input vector. */
    public double[] predictProba(double[] x) {
        double[][] a = forwardAll(x);
        return a[a.length - 1];
    }

    public int predict(double[] x) {
        return Activation.argmax(predictProba(x));
    }

    /**
     * Trains the network.
     *
     * @return per-epoch history: [epoch][0] = training loss, [epoch][1] = training accuracy,
     *         [epoch][2] = validation loss, [epoch][3] = validation accuracy
     */
    public List<double[]> train(double[][] X, int[] y, double[][] Xval, int[] yVal,
                                int epochs, int batchSize, double learningRate, double l2, long seed) {
        initAdam();
        Random rnd = new Random(seed);
        int n = X.length;
        int[] idx = new int[n];
        for (int i = 0; i < n; i++) idx[i] = i;
        List<double[]> history = new ArrayList<>();

        for (int epoch = 0; epoch < epochs; epoch++) {
            // shuffle
            for (int i = n - 1; i > 0; i--) {
                int k = rnd.nextInt(i + 1);
                int t = idx[i]; idx[i] = idx[k]; idx[k] = t;
            }
            for (int start = 0; start < n; start += batchSize) {
                int end = Math.min(n, start + batchSize);
                trainBatch(X, y, idx, start, end, learningRate, l2);
            }
            double[] tr = evaluateLoss(X, y);
            double[] va = (Xval != null && Xval.length > 0) ? evaluateLoss(Xval, yVal) : new double[]{0, 0};
            history.add(new double[]{tr[0], tr[1], va[0], va[1]});
        }
        return history;
    }

    /** Back-propagation over one mini-batch followed by an Adam update. */
    private void trainBatch(double[][] X, int[] y, int[] idx, int start, int end, double lr, double l2) {
        int L = weights.length;
        double[][][] gW = new double[L][][];
        double[][] gB = new double[L][];
        for (int l = 0; l < L; l++) {
            gW[l] = new double[weights[l].length][weights[l][0].length];
            gB[l] = new double[biases[l].length];
        }
        int m = end - start;
        for (int s = start; s < end; s++) {
            double[] x = X[idx[s]];
            double[][] a = forwardAll(x);
            // Output delta for softmax + cross-entropy: (p - onehot)
            double[] delta = a[L].clone();
            delta[y[idx[s]]] -= 1.0;
            for (int l = L - 1; l >= 0; l--) {
                double[] prev = a[l];
                for (int j = 0; j < delta.length; j++) {
                    gB[l][j] += delta[j];
                    double d = delta[j];
                    if (d == 0) continue;
                    double[] g = gW[l][j];
                    for (int i = 0; i < prev.length; i++) g[i] += d * prev[i];
                }
                if (l > 0) {
                    double[] nd = new double[prev.length];
                    for (int i = 0; i < prev.length; i++) {
                        if (prev[i] <= 0) continue; // ReLU derivative
                        double s2 = 0;
                        for (int j = 0; j < delta.length; j++) s2 += weights[l][j][i] * delta[j];
                        nd[i] = s2;
                    }
                    delta = nd;
                }
            }
        }
        // Adam update
        adamStep++;
        final double b1 = 0.9, b2 = 0.999, eps = 1e-8;
        double c1 = 1 - Math.pow(b1, adamStep), c2 = 1 - Math.pow(b2, adamStep);
        for (int l = 0; l < L; l++) {
            for (int j = 0; j < weights[l].length; j++) {
                for (int i = 0; i < weights[l][j].length; i++) {
                    double g = gW[l][j][i] / m + l2 * weights[l][j][i];
                    mW[l][j][i] = b1 * mW[l][j][i] + (1 - b1) * g;
                    vW[l][j][i] = b2 * vW[l][j][i] + (1 - b2) * g * g;
                    weights[l][j][i] -= lr * (mW[l][j][i] / c1) / (Math.sqrt(vW[l][j][i] / c2) + eps);
                }
                double g = gB[l][j] / m;
                mB[l][j] = b1 * mB[l][j] + (1 - b1) * g;
                vB[l][j] = b2 * vB[l][j] + (1 - b2) * g * g;
                biases[l][j] -= lr * (mB[l][j] / c1) / (Math.sqrt(vB[l][j] / c2) + eps);
            }
        }
    }

    /** @return {mean cross-entropy loss, accuracy} */
    public double[] evaluateLoss(double[][] X, int[] y) {
        double loss = 0;
        int correct = 0;
        for (int i = 0; i < X.length; i++) {
            double[] p = predictProba(X[i]);
            loss += -Math.log(Math.max(p[y[i]], 1e-12));
            if (Activation.argmax(p) == y[i]) correct++;
        }
        return new double[]{loss / X.length, (double) correct / X.length};
    }

    private void initAdam() {
        int L = weights.length;
        mW = new double[L][][];
        vW = new double[L][][];
        mB = new double[L][];
        vB = new double[L][];
        for (int l = 0; l < L; l++) {
            mW[l] = new double[weights[l].length][weights[l][0].length];
            vW[l] = new double[weights[l].length][weights[l][0].length];
            mB[l] = new double[biases[l].length];
            vB[l] = new double[biases[l].length];
        }
        adamStep = 0;
    }

    public int parameterCount() {
        int c = 0;
        for (int l = 0; l < weights.length; l++) c += weights[l].length * (weights[l][0].length + 1);
        return c;
    }

    // ---- getters / setters (used for JSON persistence) ----
    public int[] getLayerSizes() { return layerSizes; }
    public void setLayerSizes(int[] layerSizes) { this.layerSizes = layerSizes; }
    public double[][][] getWeights() { return weights; }
    public void setWeights(double[][][] weights) { this.weights = weights; }
    public double[][] getBiases() { return biases; }
    public void setBiases(double[][] biases) { this.biases = biases; }
}
