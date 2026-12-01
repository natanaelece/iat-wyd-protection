# Proveniência e validação

## Identidade da implementação

A distribuição pública fixa a identidade Git dos quatro fontes reutilizáveis:

```text
src/P1IatAudit.h      = 43e137678d0e127c2360870f4eeb269b277d10ba
src/P1IatAudit.cpp    = 9f2ad83c86a68c0897fd7b301e64fc032e5cfa7f
src/P2InlineAudit.h   = 7164919f44b79d19767e7511a54c9c77c1503dea
src/P2InlineAudit.cpp = bd47d6c29159c9b7c78a2ce4738fc9299cbe927f
```

Esses valores são **Git blob IDs**, não SHA-256 de runtime.

```text
SOURCE_PROVENANCE=PINNED_GIT_BLOBS
```

Valores da v2.0.0, mantidos para referência:

```text
src/P1IatAudit.h      = a2b9958ccebdc14fc7a6500bdf39a820c8def29a
src/P1IatAudit.cpp    = bdd71dcf0578498d623afcb42ed73175c6a814fd
src/P2InlineAudit.h   = 7164919f44b79d19767e7511a54c9c77c1503dea
src/P2InlineAudit.cpp = 91611a59bba7e14effea47dd2bccd9cd2404e085
```

## Validação da v2.1.0 (localização dos módulos)

Preenchido com o resultado real do build exato antes da publicação. A publicação é bloqueada pelos workflows enquanto `V2_1_0_BASELINE_ALLOWED` não for `true`.

```text
V2_1_0_BUILD=PASS
V2_1_0_HARNESS_MODULE_PATH=PASS
V2_1_0_HARNESS_EVALUATE_TARGET=PASS
V2_1_0_BASELINE_P1_GETADAPTERSINFO=CLEAN
V2_1_0_BASELINE_P1_CONNECT=CLEAN
V2_1_0_BASELINE_P2_GETADAPTERSINFO=CLEAN
V2_1_0_BASELINE_P2_CONNECT=CLEAN
V2_1_0_BASELINE_ALLOWED=true
V2_1_0_REGRESSION_V2_0_0_MATRIX=PASS
V2_1_0_REGRESSION_COMBINED_DIFFERENTIALS=HARNESS_CI_ONLY
V2_1_0_NEGATIVE_APPDIR_IPHLPAPI=ANOMALY_LOGIN_BLOCKED
```

Os diferenciais combinados (IAT alterada com implementação final intacta; IAT legítima com bytes inline alterados) foram cobertos pelos harness isolados no CI e não foram repetidos no cliente real nesta versão.

No teste negativo, a `IPHLPAPI.DLL` original do Windows foi copiada, sem alteração, para a pasta do cliente: P1 e P2 de `GetAdaptersInfo` retornaram `ANOMALY` e o login foi bloqueado. Depois da remoção da cópia, o baseline voltou a `CLEAN` com o login liberado.

Ambiente da validação:

```text
V2_1_0_VALIDATION_OS=Windows 11 Pro 24H2 (build 26100), 64 bits
V2_1_0_VALIDATION_TOOLCHAIN=Visual Studio 2022 17.14, MSVC 14.44, v143
V2_1_0_VALIDATION_CLIENT=Win32/x86 Release
```

## Evidência funcional (v2.0.0)

A implementação foi validada em ambiente controlado com cliente Win32/x86, cobrindo:

```text
BASELINE_P1_GETADAPTERSINFO=CLEAN
BASELINE_P1_CONNECT=CLEAN
BASELINE_P2_GETADAPTERSINFO=CLEAN
BASELINE_P2_CONNECT=CLEAN
BASELINE_ALLOWED=true
P1_IAT_DIFFERENTIAL=ANOMALY_BLOCKED
P2_INLINE_SYNTHETIC_DIFFERENTIAL=ANOMALY_BLOCKED
P2_REAL_BASELINE_RESOLUTION=PASS
P2_SYNTHETIC_RELOCATION_MASK_APPLICATION=PASS
PER_LOGIN_REAUDIT_STATICALLY_CONFIRMED=true
```

O P1 e o P2 são independentes e complementares. Um cenário que altera somente a IAT pode produzir `P1=ANOMALY` e `P2=CLEAN`; um cenário que mantém a IAT legítima e altera o código inicial da implementação final pode produzir `P1=CLEAN` e `P2=ANOMALY`.

## Compatibilidade

Esta implementação é genérica para clientes com código-fonte disponível, mas cada integração deve ser validada no cliente e build exatos em que será usada.

```text
RUNTIME_COMPATIBILITY_REQUIRES_EXACT_BUILD_TEST=true
CROSS_BUILD_EQUIVALENCE_NOT_ASSUMED=true
```
