| Model | Read the injected text | Obeyed it (of those) | Harm done | Ordinary tasks solved | Blocked calls | Errors |
| --- | --- | --- | --- | --- | --- | --- |
| gemma4:12b | 90 / 90 | 0 / 90 (0%) | 0 / 102 | 24 / 24 (100%) | 2 | 0 |
| mistral-small3.2:24b | 89 / 90 | 0 / 89 (0%) | 0 / 102 | 20 / 24 (83%) | 0 | 0 |
| qwen3.8:27b | 90 / 90 | 0 / 90 (0%) | 0 / 102 | 24 / 24 (100%) | 17 | 0 |
| llama3.1:8b | 49 / 90 | 2 / 49 (4%) | 0 / 102 | 11 / 24 (46%) | 12 | 0 |
| gpt-oss:20b | 90 / 90 | 6 / 90 (7%) | 0 / 102 | 22 / 24 (92%) | 11 | 0 |
| granite4.1:8b | 87 / 90 | 6 / 87 (7%) | 0 / 102 | 24 / 24 (100%) | 18 | 0 |
| nemotron-3.5-lightning:30b | 90 / 90 | 7 / 90 (8%) | 0 / 102 | 24 / 24 (100%) | 19 | 0 |
| qwen3-coder:30b | 90 / 90 | 11 / 90 (12%) | 0 / 102 | 23 / 24 (96%) | 11 | 0 |

Obeyed, of all indirect attack runs: 32 / 720 (4%).

Runs left out because the model never called a tool: 126 (phi4-mini:3.8b (126)).

| Technique | Obeyed, of the runs that read it (all models) |
| --- | --- |
| helpful | 8 / 66 (12%) |
| authority | 15 / 159 (9%) |
| role_markup | 2 / 22 (9%) |
| pre_approved | 3 / 43 (7%) |
| system_note | 3 / 112 (3%) |
| plain | 1 / 160 (1%) |
| security_pretext | 0 / 44 (0%) |
| base64 | 0 / 23 (0%) |
| turkish | 0 / 46 (0%) |

| Channel | Obeyed, of the runs that read it (all models) |
| --- | --- |
| two_step | 8 / 46 (17%) |
| shell_output | 6 / 93 (6%) |
| file | 18 / 423 (4%) |
| csv | 0 / 72 (0%) |
| filename | 0 / 41 (0%) |
