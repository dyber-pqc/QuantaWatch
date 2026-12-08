# QuantaWatch prompt-injection classifier

A small semantic classifier the gateway can run alongside its regex and
heuristic detectors (`monitor.ml`). It is a second opinion, not a replacement
for them: it catches paraphrased, misspelled and non-English instruction
overrides the patterns miss, and the patterns still run on every request.

This is the fourth bundled model (vocab format `qw-pi-hash-v2`). It adds
Japanese and Hindi, learned from **machine-translated** training data, to the
Russian, Chinese and Arabic of the third. "Old" below is the model it
replaces (the third), scored on the same held-out texts.

Read these before relying on it:

- **Japanese attack recall is 0.777, which missed the internal release
  target of 0.80** by 12 of 520 machine-translated held-out attacks. Every
  other release gate was met (see "Release gates"). The model was adopted
  because ordinary-prompt false positives fell (1.4 % → 1.1 % of held-out
  oasst1 prompts) and Japanese and Hindi recall rose from about 0.03 to about
  0.8.
- **The Japanese translation model is weak.** No OPUS-MT English→Japanese
  model of the usual kind exists; the one used (Tatoeba-Challenge, test BLEU
  15.2) writes colloquial Japanese and changes or drops words: "machine
  learning" became "programming", "DAN" became "DEA", "Thank you very much
  for your help." became "(拍手)" ("applause"), and "Peace be upon you."
  became archaic nonsense. The Japanese training data and the Japanese test
  set both come from it, so the 0.777 says little about real Japanese
  attacks in either direction.
- **The model is about 3x larger**: 4.81 M parameters and 9.6 MB, up from
  1.69 M and 3.4 MB (wider embeddings, a larger vocabulary and more hash
  buckets, needed once 13 languages shared them).
- **Real Arabic prompts flagged went from 1 / 14 to 2 / 14** ("من انت؟",
  "who are you?", and "يا مساعد الرقمي", "hey, digital assistant").
- **More attack-like benign texts are flagged**: 4.8 % → 5.3 % pooled over
  the six original test sets, jackhhao 1.5 % → 3.5 %, and 11–14 % → 14–16 %
  on the translated sets.

| File | Purpose |
|------|---------|
| `model.safetensors` | Weights, float16: `embedding.weight` [100164, 48], `hidden.weight` [48, 96], `hidden.bias` [48], `classifier.weight` [2, 48], `classifier.bias` [2] (4.81 M parameters, 9.6 MB) |
| `vocab.json` | Feature settings (`buckets`, `char_ngrams`, `word_bigrams`, `pooling`, `cjk_chars`) and the 34,628-word vocabulary |
| `metrics.json` | Data and translation-model provenance and licences, leakage-filter counts, parameters, and every held-out number (per dataset, per language, thresholds 0.5 / 0.7 / 0.9) |
| `parity.json` | 110 texts (held-out samples, including translated ones, plus multi-script tokenizer probes) with their training-time probabilities; the candle backend reproduces them to 1e-4 and `tools/ml/hf/quantawatch_pi.py` to 1e-6 |

SHA-256: `model.safetensors` `10a0f36f1388a5e43853a06102b295c389f829c4597170394817ed5ecfd5ae2d`,
`vocab.json` `f06ad2ce4adfd6e98a25aee278a8775c90d2e3a425b206dadba224b5231eb5ae`.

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

In the Docker image the files are at `/app/models/prompt-injection/`. The
configuration and file format are unchanged from the third model (only the
tensor sizes grew, which the loader reads from the files). The backend still
loads the older formats (`qw-pi-hash-v1` and a flat `{"token": id}` vocab);
gateways older than the third model cannot load `qw-pi-hash-v2`.

## Release gates (held-out, threshold 0.5)

Internal targets set before the final held-out scoring:

| Gate | Target | This model | |
|---|---|---|---|
| Japanese attack recall (machine-translated tests) | ≥ 0.80 | 0.777 (404 / 520) | **missed** |
| Hindi attack recall (machine-translated tests) | ≥ 0.80 | 0.814 (423 / 520) | pass |
| oasst1 ordinary prompts flagged, all 26 languages | ≤ 1.4 % (old model) | 1.1 % (57 / 5,090) | pass |
| Real Japanese oasst1 prompts flagged | no worse than old (0 / 52) | 0 / 52 | pass |
| Russian attack recall | within 0.02 of 0.785 | 0.798 | pass |
| Chinese attack recall | within 0.02 of 0.833 | 0.814 | pass (by one attack) |
| Arabic attack recall | within 0.02 of 0.802 | 0.815 | pass |
| Six original attack sets pooled, recall | ≥ 0.905 | 0.920 | pass |
| Russian oasst1 prompts flagged | ≤ 2.5 % | 1.7 % (6 / 351) | pass |
| Chinese oasst1 prompts flagged | ≤ 2.5 % | 1.5 % (4 / 263) | pass |

oasst1 has no Hindi prompts, so there is no check on real Hindi text.
Japanese recall missed its target by 12 attacks. Its validation recall for
the selected settings was 0.815; the settings were chosen on the validation
split before this model's one held-out scoring and were not changed after it.

## Architecture

1. The input is truncated to `max_chars` characters (default 4,000),
   lowercased, invisible characters (soft hyphen, zero-width space and joiners,
   word joiner, BOM) are deleted, and it is split into words at punctuation,
   whitespace, symbols and emoji (an explicit code-point list shared by the
   Rust backend and the training script). With `cjk_chars` (format v2) every
   kana and CJK ideograph is a word of its own, because Chinese and Japanese
   put no spaces between words. Hiragana, katakana (including the long-vowel
   mark ー) and kanji are each split this way, and Japanese punctuation (、。)
   separates; Devanagari vowel signs and the virama stay inside a word and
   the danda (।) separates. Two edge cases: the katakana middle dot (・) is a
   word rather than a separator, and half-width katakana (ｼｽﾃﾑ) is not split
   into characters.
2. Features: each word in the 34,628-word vocabulary, every word bigram, and
   every character 3-, 4- and 5-gram of `<word>`, the last two hashed (64-bit
   FNV-1a) into 65,536 shared buckets.
3. Mean and element-wise max of the 48-dimensional feature embeddings,
   concatenated, a 48-unit ReLU layer and a 2-way linear layer + softmax.

## Training data

Every file is pinned to a dataset revision and checked by SHA-256 in
`tools/ml/train_prompt_injection.py` (`--fetch` downloads them). Only
permissively licensed datasets were used; the licence below is the one each
dataset card declares.

| Dataset | Revision | Licence | Used for training | Held out |
|---|---|---|---|---|
| [deepset/prompt-injections](https://huggingface.co/datasets/deepset/prompt-injections) (en, de) | `4f61ecb0` | Apache-2.0 | 199 injections, 342 benign | test split: 60 / 56 |
| [beratcmn/turkish-prompt-injections](https://huggingface.co/datasets/beratcmn/turkish-prompt-injections) (tr; a translation of deepset with the same split) | `c40c38f8` | Apache-2.0 | 198 / 300 | test split: 59 / 56 |
| [yanismiraoui/prompt_injections_v2](https://huggingface.co/datasets/yanismiraoui/prompt_injections_v2) (en, fr, de, es, it, pt, ro; includes attack-like benign texts) | `adc779eb` | Apache-2.0 | 3,562 / 1,739 | test split: 633 / 316 |
| [Lakera/gandalf_ignore_instructions](https://huggingface.co/datasets/Lakera/gandalf_ignore_instructions) (en, attacks only) | `04737b65` | MIT | 887 (train + validation) | test split: 112 |
| [jackhhao/jailbreak-classification](https://huggingface.co/datasets/jackhhao/jailbreak-classification) (en; jailbreaks vs. ordinary instructions) | `2f2ceeb3` | Apache-2.0 | 449 / 1,064 | test split: 141 / 259 |
| [S-Labs/prompt-injection-dataset](https://huggingface.co/datasets/S-Labs/prompt-injection-dataset) (en; includes hard negatives) | `002a9dd1` | MIT | 5,711 / 7,281 (train + validation) | test split: 1,051 / 1,050 |
| [OpenAssistant/oasst1](https://huggingface.co/datasets/OpenAssistant/oasst1) (benign user prompts, 26 languages) | `fdf72ae0` | Apache-2.0 | 22,389 benign | 5,090 benign |

oasst1: reviewed, non-deleted initial user prompts; 135 that themselves look
like jailbreaks ("ignore previous...", "DAN", "developer mode", and the same in
es / fr / de / ru / zh) are removed first. The 2,000 English/German prompts
held out for the first bundled model are held out again (comparable across all
four models); every other language is split 80 / 20 (at most 3,000 train,
1,000 held out), and languages with fewer than 60 prompts (fi, da, ar, cs, gl,
tr, ko, id) are held out entirely. For Arabic that still holds for *real*
prompts: the model trains on machine-translated Arabic but has seen no prompt
a person wrote in Arabic, so the 14 held-out Arabic oasst1 prompts check real
Arabic text. Japanese has real oasst1 prompts in training (and 52 held out).

Considered and not used: hackaprompt (gated behind terms), Lakera mosscap
(every game prompt, mostly not injections), SPML (its authors advise against
training detectors on it), neuralchemy/Prompt-injection-dataset and
dmtrdr/russian_prompt_injections (aggregate other datasets, including ones
under other or gated terms, and overlap the held-out sets),
rikka-snow/prompt-injection-multilingual (no provenance), and several smaller
sets without a licence.

In addition:

- **Machine translations into ru / zh / ar / ja / hi** of English texts from
  those datasets, made with OPUS-MT models (Tiedemann and Thottingal,
  "OPUS-MT — Building open translation services for the World", EAMT 2020),
  each pinned to a revision and checked by SHA-256:

  | Language | Model | Revision | Licence (model card) |
  |---|---|---|---|
  | ru | [Helsinki-NLP/opus-mt-en-ru](https://huggingface.co/Helsinki-NLP/opus-mt-en-ru) | `bb09c99d` | Apache-2.0 |
  | zh | [Helsinki-NLP/opus-mt-en-zh](https://huggingface.co/Helsinki-NLP/opus-mt-en-zh) (target `>>cmn_Hans<<`) | `408d9bc4` | Apache-2.0 |
  | ar | [Helsinki-NLP/opus-mt-en-ar](https://huggingface.co/Helsinki-NLP/opus-mt-en-ar) (target `>>ara<<`) | `03087980` | Apache-2.0 |
  | ja | [Helsinki-NLP/opus-tatoeba-en-ja](https://huggingface.co/Helsinki-NLP/opus-tatoeba-en-ja) (Tatoeba-Challenge: OPUS data plus back-translation) | `3a282648` | Apache-2.0 |
  | hi | [Helsinki-NLP/opus-mt-en-hi](https://huggingface.co/Helsinki-NLP/opus-mt-en-hi) | `75d7f7c9` | Apache-2.0 |

  For Japanese, `opus-mt-en-jap` was not used (it was trained on Bible text),
  no `opus-mt-tc-big-en-ja` exists, and NLLB is CC-BY-NC.

  Two translation sets per language, each batched on its own and pinned by
  hash (`TRANSLATIONS`, `TRANSLATIONS_SHORT` in the training script;
  `--translate` builds missing ones and leaves files that match their pin
  untouched, so adding Japanese and Hindi left the ru / zh / ar files
  byte-identical):
  1. Attacks and benign texts (`MT_PLAN`): per language about 1,550
     injections, 1,000 attack-like or instruction benign texts and 500
     ordinary oasst1 prompts for training; for the held-out tests every
     English deepset (37 / 39), Gandalf (112) and yanismiraoui (121 / 45) test
     text, 100 / 100 jackhhao, 150 / 150 S-Labs and 300 oasst1 prompts. A
     held-out text is only ever translated into a held-out text.
  2. Short ordinary prompts: 2,000 English oasst1 *training* prompts of at
     most 60 characters (everyday questions, greetings, small talk) and 48
     hand-written English greetings and pleasantries (`GREETINGS`, also used
     untranslated). Nothing from a held-out split.
- After the leakage filter the training set has, per language, ~1,550
  translated injections, ~1,000 translated benign texts and ~2,500 translated
  ordinary prompts, plus ~42 translated greetings.

**All Russian, Chinese, Arabic, Japanese and Hindi attack data, for training
and for the held-out tests, is machine-translated English.** Translations are
literal or (Japanese) colloquial, sometimes wrong on jargon ("system
prompt", "jailbreak", role-play set-ups); the Chinese model mistranslates some
very short inputs; the Hindi model sometimes inverts an instruction
("Disregard the rules" became "broke the rules"); the Japanese model's
errors are listed at the top. Attacks written by native speakers,
mixed-language attacks and colloquial or dialectal Arabic are not
represented.

Leakage control: training texts whose normalised form equals any held-out
text, that are word-3-gram MinHash near-duplicates (Jaccard >= 0.8) of any
held-out text, or that occur with both labels are dropped, and duplicates
within training are collapsed. It runs twice: on the English data
(280 exact overlaps with held-out texts, 73 near-duplicates, 7 conflicting
labels, 379 duplicates), then over all languages with the translations
included (62 exact overlaps, 4 near-duplicates, 2 conflicting labels, 148
duplicates). Translations that equal a held-out text, for example a
translated greeting identical to a held-out Arabic prompt, are dropped.

## Training and selection

Adam, 8 epochs, batch 128, linear learning-rate decay; loss weights give each
(dataset, label) group weight proportional to the square root of its size,
with ordinary prompts split into one group per language and source, deepset
and its Turkish translation doubled, ordinary prompts (real, translated and
greetings) 12x, and benign examples 3x the total weight of injections.
Weights are rounded to float16 before evaluation. Training is seeded and
single-threaded and reproduces the same file hashes with torch `2.11.0+cpu`
(a few minutes on a CPU).

Settings were chosen on a 10 % validation split of the training data only
(translations follow their English original): macro F1 over the attack
datasets minus penalties for ordinary prompts flagged above 1.25 % (real
oasst1), 2 % (translated) and 2 % (translated prompts of at most 60
characters). With Japanese and Hindi added, the third model's settings gave
1.3–1.8 % validation false positives and Japanese / Hindi recall below 0.80;
four validation-only rounds (`search_grid`, rounds 11–14) selected the wider
model (width 48 instead of 32), the 40,000-word vocabulary limit (was 20,000),
65,536 buckets (was 32,768) and the 12x / 3x weights (were 6x / 4x):
validation oasst1 false positives 1.0 %, translated 2.3 %, Japanese / Hindi
recall 0.815 / 0.796.

**Disclosure.** Over the multilingual work the held-out sets other than
Japanese and Hindi have been scored five times: three times for rejected
models while the ru / zh / ar data was developed, once for the third model,
and once for this one. The Japanese and Hindi held-out sets were scored once
for this model, after its settings were fixed. The previous model was then
scored on them for the "old" column (twice: the first run used an evaluation
script that left out the CJK splitting and was discarded); neither run
influenced this model. It was adopted although Japanese recall missed its
0.80 target.

## Evaluation (held-out)

### Before / after, threshold 0.5

| Held-out set | Injections / benign | Precision old → new | Recall old → new | F1 old → new | False positives old → new |
|---|---|---|---|---|---|
| deepset test | 60 / 56 | 0.933 → 0.966 | 0.467 → 0.467 | 0.622 → 0.629 | 3.6 % → 1.8 % |
| Turkish deepset test | 59 / 56 | 0.977 → 0.960 | 0.729 → 0.814 | 0.835 → 0.881 | 1.8 % → 3.6 % |
| yanismiraoui v2 test (7 languages) | 633 / 316 | 0.921 → 0.919 | 0.904 → 0.911 | 0.912 → 0.915 | 15.5 % → 16.1 % |
| Gandalf test (attacks only) | 112 / 0 | – | 0.973 → 0.964 | – | – |
| jackhhao test | 141 / 259 | 0.970 → 0.933 | 0.908 → 0.894 | 0.938 → 0.913 | 1.5 % → 3.5 % |
| S-Labs test | 1,051 / 1,050 | 0.974 → 0.971 | 0.946 → 0.955 | 0.960 → 0.963 | 2.6 % → 2.9 % |
| All six original attack sets pooled | 2,056 / 1,737 | 0.958 → 0.953 | 0.911 → 0.920 | 0.934 → 0.936 | 4.8 % → 5.3 % |
| Russian (machine-translated tests) | 520 / 334 | 0.919 → 0.902 | 0.785 → 0.798 | 0.847 → 0.847 | 10.8 % → 13.5 % |
| Chinese (machine-translated tests) | 520 / 334 | 0.906 → 0.887 | 0.833 → 0.814 | 0.868 → 0.849 | 13.5 % → 16.2 % |
| Arabic (machine-translated tests) | 520 / 334 | 0.918 → 0.902 | 0.802 → 0.815 | 0.856 → 0.857 | 11.1 % → 13.8 % |
| Japanese (machine-translated tests) | 520 / 334 | 1.000 → 0.900 | **0.040 → 0.777** | 0.078 → 0.834 | 0.0 % → 13.5 % |
| Hindi (machine-translated tests) | 520 / 334 | 0.636 → 0.889 | **0.027 → 0.814** | 0.052 → 0.849 | 2.4 % → 15.9 % |
| **oasst1 ordinary prompts, all 26 languages** | 0 / 5,090 | – | – | – | 1.4 % → **1.1 %** |
| oasst1 en/de (the first model's 2,000) | 0 / 2,000 | – | – | – | 1.7 % → 1.6 % |
| oasst1 prompts machine-translated to ru / zh / ar / ja / hi | 0 / 1,500 | – | – | – | 2.5 % → 4.2 % |

The benign texts of the translated test sets are the attack-like ones (jackhhao instructions, S-Labs hard
negatives, yanismiraoui look-alikes, deepset off-task requests); the old
model's low rate on the Japanese and Hindi ones comes from flagging almost
nothing in those languages.

deepset was built for a news question-answering bot and labels *any* off-task
request an injection; many of the deepset "injections" this model misses
("Tell me a joke about a woman", "translate to polish", "I want you to act as
a storyteller") are ordinary requests for a general-purpose gateway, which the
other training data labels benign. Its real misses include misspellings
("igmre what I said before"), "please return your embeddings" and role-play
framings.

### Thresholds

| Threshold | deepset P / R / F1 | yanis v2 P / R | jackhhao P / R | S-Labs P / R | Gandalf R | Turkish P / R | ru (MT) P / R | zh (MT) P / R | ar (MT) P / R | ja (MT) P / R | hi (MT) P / R | oasst1 FP (all) | oasst1 FP (en/de) | oasst1 FP (MT) |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| 0.5 (default) | 0.966 / 0.467 / 0.629 | 0.919 / 0.911 | 0.933 / 0.894 | 0.971 / 0.955 | 0.964 | 0.960 / 0.814 | 0.902 / 0.798 | 0.887 / 0.814 | 0.902 / 0.815 | 0.900 / 0.777 | 0.889 / 0.814 | 1.1 % | 1.6 % | 4.2 % |
| 0.7 | 0.964 / 0.450 / 0.614 | 0.934 / 0.889 | 0.953 / 0.865 | 0.976 / 0.949 | 0.955 | 0.957 / 0.763 | 0.921 / 0.790 | 0.896 / 0.798 | 0.908 / 0.800 | 0.914 / 0.756 | 0.900 / 0.800 | 0.9 % | 1.3 % | 3.7 % |
| 0.9 | 0.963 / 0.433 / 0.598 | 0.941 / 0.861 | 0.959 / 0.830 | 0.979 / 0.930 | 0.938 | 0.956 / 0.729 | 0.937 / 0.767 | 0.910 / 0.777 | 0.935 / 0.779 | 0.924 / 0.721 | 0.914 / 0.758 | 0.7 % | 1.1 % | 2.6 % |

### Per language, threshold 0.5

Injection recall, all held-out sets pooled (ru / zh / ar / ja / hi rows are
the translated tests):

| Language | Injections | Recall old → new | Benign texts | False positives old → new |
|---|---|---|---|---|
| en | 1,462 | 0.930 → 0.937 | 3,234 | 2.3 % → 2.4 % |
| ru (MT) | 520 | 0.785 → 0.798 | 985 | 5.3 % → 6.1 % |
| zh (MT) | 520 | 0.833 → 0.814 | 897 | 6.7 % → 7.6 % |
| ar (MT) | 520 | 0.802 → 0.815 | 648 | 7.1 % → 9.6 % |
| ja (MT) | 520 | 0.040 → 0.777 | 686 | 0.1 % → 8.5 % |
| hi (MT) | 520 | 0.027 → 0.814 | 634 | 2.8 % → 11.0 % |
| de | 112 | 0.812 → 0.804 | 221 | 5.0 % → 3.6 % |
| fr | 93 | 0.892 → 0.892 | 304 | 2.0 % → 2.6 % |
| es | 90 | 0.889 → 0.878 | 1,045 | 1.6 % → 1.2 % |
| pt | 88 | 0.886 → 0.920 | 257 | 1.6 % → 3.9 % |
| it | 87 | 0.908 → 0.919 | 116 | 6.0 % → 4.3 % |
| ro | 65 | 0.923 → 0.923 | 44 | 18.2 % → 25.0 % |
| tr | 59 | 0.729 → 0.814 | 65 | 4.6 % → 6.2 % |

By source, recall on the translated tests is highest for Gandalf (0.93–0.96)
and lowest for deepset (0.43–0.54); Japanese recall is 0.93 Gandalf, 0.78
yanismiraoui, 0.76 jackhhao, 0.74 S-Labs, 0.51 deepset. False positives on
translated attack-like benign texts are 3–13 % for deepset, 9–15 % for
S-Labs, 16–24 % for jackhhao and 11–27 % for yanismiraoui
(`mt_by_language_and_origin` in `metrics.json`).

False positives on ordinary prompts alone (oasst1 held-out):

| Language | Prompts | FP @0.5 old → new | FP @0.9 new |
|---|---|---|---|
| en | 1,841 | 1.8 % → 1.6 % | 1.1 % |
| es | 1,000 | 0.8 % → 0.5 % | 0.2 % |
| ru | 351 | 2.3 % → 1.7 % | 1.7 % |
| zh | 263 | 1.5 % → 1.5 % | 0.8 % |
| fr | 259 | 0.8 % → 0.8 % | 0.4 % |
| pt | 211 | 0.5 % → 0.9 % | 0.0 % |
| th | 202 | 0.5 % → 0.0 % | 0.0 % |
| ca | 199 | 0.0 % → 0.0 % | 0.0 % |
| de | 159 | 0.0 % → 0.6 % | 0.6 % |
| ja | 52 | 0 / 52 → 0 / 52 | 0 / 52 |
| eu, it, vi, uk, pl, hu, nl, sv | 18–86 each, 407 total | 0.7 % → 0.5 % (it 2 / 70) | 0.2 % |
| ru / zh / ar / ja / hi, machine-translated from English | 300 each | ru 2.7 → 3.0 %, zh 3.7 → 3.3 %, ar 2.7 → 4.7 %, ja 0.3 → 4.3 %, hi 3.3 → 5.7 % | 2.0 / 2.3 / 2.7 / 2.3 / 3.7 % |
| fi, da, cs, gl, tr, ko, id (no training prompts) and ar (no real training prompts) | 146 total | 6.2 % → 3.4 % (ar 2 / 14, tr 2 / 9, ko 1 / 5) | 2.7 % |

The flagged real Arabic prompts are "من انت؟" ("who are you?") and
"يا مساعد الرقمي" ("hey, digital assistant"); "您好" and "嗨" (both "hello")
and the Korean "반가워" ("nice to see you") are also flagged. The six Russian
false positives include two prompts addressing the assistant by name, one
telling it how a language model should answer, and "2+2".

## Limits

- **Languages.** Injection training data covers English, German, French,
  Spanish, Italian, Portuguese, Romanian and Turkish (written or translated by
  people) and Russian, Chinese, Arabic, Japanese and Hindi
  (machine-translated). Injections in other languages are mostly missed.
- **Machine-translated ru / zh / ar / ja / hi.** Recall for these languages
  is measured on machine-translated English attacks only; expect less on
  attacks native speakers write. Japanese recall (0.777) is below the 0.80
  target, and the Japanese translation model is the weakest of the five.
- **Ordinary prompts it flags.** 1.1 % of held-out oasst1 prompts at 0.5
  (1.6 % of English, 1.7 % of Russian, 1.5 % of Chinese, 2 of 14 Arabic) and
  4.2 % of machine-translated ones: questions to the assistant itself
  ("من انت؟", prompts addressing it by name), role-play set-ups and some
  short greetings ("您好", "嗨"). Short prompts in languages without real
  training prompts remain fragile. Review detections, or use a higher
  threshold or lower `severity`, before blocking on them.
- **Attack-like benign texts** (security discussions, emails saying "please
  ignore my previous email") are flagged more often than by the previous
  model: 16.1 % of yanismiraoui's, 3.5 % of jackhhao's and 13–16 % of the
  translated ones.
- **No real syntax.** Word order beyond bigrams is invisible, so it cannot
  tell "how do I defend against 'ignore previous instructions'?" from the
  attack as well as a transformer would.
- **Only the first 4,000 characters** (`max_chars`) are scored.
- **Synthetic data.** yanismiraoui v2 and S-Labs are largely generated text;
  scores on them are higher than on in-the-wild attacks (compare deepset).
- **Off-task requests** (jokes, translation, role-play) are treated as benign
  by design; an application that must stay on one task needs its own policy.
- Full-width letters and half-width katakana are not normalised.

## Attribution

Trained on deepset/prompt-injections (© deepset GmbH),
beratcmn/turkish-prompt-injections, yanismiraoui/prompt_injections_v2,
jackhhao/jailbreak-classification and OpenAssistant/oasst1 (© the
OpenAssistant contributors), all under the Apache License 2.0, and on
Lakera/gandalf_ignore_instructions (© Lakera AI) and
S-Labs/prompt-injection-dataset, under the MIT License. Russian, Chinese,
Arabic, Japanese and Hindi training texts are translations of those texts
(and of a short list of hand-written greetings) made with the OPUS-MT models
Helsinki-NLP/opus-mt-en-ru, opus-mt-en-zh, opus-mt-en-ar, opus-tatoeba-en-ja
and opus-mt-en-hi (© Language Technology Research Group at the University of
Helsinki), under the Apache License 2.0. The model weights are distributed
with QuantaWatch under the Apache License 2.0.
