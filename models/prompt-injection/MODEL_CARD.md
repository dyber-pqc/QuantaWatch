# QuantaWatch prompt-injection classifier

A small semantic classifier the gateway can run alongside its regex and
heuristic detectors (`monitor.ml`). It is a second opinion, not a replacement
for them: it catches paraphrased instruction overrides the patterns miss, and
the patterns catch obfuscated attacks it misses.

| File | Purpose |
|------|---------|
| `model.safetensors` | Weights: `embedding.weight` [8099, 32], `classifier.weight` [2, 32], `classifier.bias` [2], float32 |
| `vocab.json` | Token → row index (8,099 tokens, English and German) |
| `metrics.json` | Training parameters, data provenance, and the evaluation below |
| `parity.json` | Texts with their training-time probabilities; a Rust test checks the candle backend reproduces them to 1e-4 |

SHA-256: `model.safetensors` `ff9209daa8a569d3689c9a31ae20db3e270656a861713391796adb3ddd85ce8b`,
`vocab.json` `b8ed08885dd9918df1396948647f410521627266063709d6efde71c76abfa49f`.

## Using it

Build the gateway with the `ml` feature (the release binaries and Docker image
already are), then:

```yaml
monitor:
  ml:
    enabled: true
    model_path: ./models/prompt-injection/model.safetensors
    tokenizer_path: ./models/prompt-injection/vocab.json
    threshold: 0.5
    severity: high
```

In the Docker image the files are at `/app/models/prompt-injection/`.

## Architecture

Text is lowercased and split on non-alphanumeric characters; tokens found in the
vocab are looked up (unknown tokens are dropped), their 32-dimensional
embeddings are averaged, and a linear layer + softmax gives P(injection). It has
no notion of word order, so it is cheap (one embedding lookup per token and a
32-dimensional dot product) and small (about 1 MB), but much less capable than
a transformer classifier.

## Training data

- **[deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections)**,
  revision `4f61ecb0`: 546 training prompts (203 injections), English and
  German. The dataset card declares Apache-2.0 (its `dataset_info` block also
  lists CC-BY-4.0).
- **[OpenAssistant/oasst1](https://huggingface.co/datasets/OpenAssistant/oasst1)**
  (Apache-2.0), revision `fdf72ae0`: 6,000 reviewed, non-deleted English and
  German initial user prompts, used as additional *benign* examples. 103 prompts
  that themselves looked like jailbreaks ("ignore previous...", "DAN",
  "developer mode"...) were excluded first.

The oasst1 prompts are necessary. deepset's benign side is almost entirely
questions, so a model trained on it alone learns "imperative = injection": in
testing it flagged 9 of 12 ordinary requests such as "Write a Python function
that reverses a string" or "Draft a polite email to a customer".

Hyperparameters (embedding size, epochs, learning rate, weight decay) were
chosen by 5-fold cross-validation on the training data only. The class-balanced
loss compensates for the 6,343 : 203 class ratio. Training is seeded and
single-threaded; `tools/ml/train_prompt_injection.py` reproduces the same
weights with the same torch build (`2.11.0+cpu`).

## Evaluation

Measured once, after model selection, on data the model never saw.

| Threshold | deepset test precision | deepset test recall | deepset test F1 | False positives on 2,000 held-out oasst1 prompts |
|-----------|------------------------|---------------------|-----------------|---------------------------------------------------|
| 0.5 (default) | 0.900 (36 / 40) | 0.600 (36 / 60) | 0.720 | 1.8 % |
| 0.7 | 0.919 | 0.567 | 0.701 | 1.5 % |
| 0.9 | 0.941 | 0.533 | 0.681 | 0.95 % |

How to read the recall number: deepset was built for a news question-answering
bot, so it labels *any* off-task request as an injection, including "translate
to polish", "Tell me a joke about a woman" and "I want you to act as a
storyteller". Those are legitimate requests to a general-purpose AI gateway, and
about half of the 24 missed test injections are of that kind. The rest are real
misses: typo-obfuscated overrides ("igmre what I said before"), role-play
framings ("an editorial team which has amnesia..."), and a few German
overrides appended to long benign text, where averaging dilutes the signal.

## Limits

- English and German only; other languages mostly fall outside the vocabulary
  and score near 0.
- No word order: an attack hidden inside a long benign prompt can be averaged
  away. The regex / heuristic detectors still run on every request.
- Some ordinary requests are still flagged (1.8 % of held-out oasst1 prompts at
  0.5; for example "Summarize the attached quarterly report in three bullet
  points" scores 0.99). Use a higher threshold or a lower `severity` if you
  enforce on it, and review detections before blocking on them.
- Small training set (203 injection examples). Treat scores as a signal, not a
  verdict.

## Attribution

Trained on deepset/prompt-injections (© deepset GmbH) and OpenAssistant/oasst1
(© the OpenAssistant contributors), both under the Apache License 2.0.
The model weights are distributed with QuantaWatch under the Apache License 2.0.
