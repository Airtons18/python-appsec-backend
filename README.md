# 🛡️ Python AppSec & Back-end Lab

[![Python AppSec CI](https://github.com/Airtons18/python-appsec-backend/actions/workflows/ci.yml/badge.svg)](https://github.com/Airtons18/python-appsec-backend/actions/workflows/ci.yml)

Laboratório prático de **Engenharia de Software Back-end e Segurança de Aplicações (AppSec)** desenvolvido 100% em **Python puro** (sem dependências externas prontas de análise e sem código gerado por IA), com foco no domínio sólido de algoritmos, estruturas de dados, Programação Orientada a Objetos (POO), Bancos de Dados SQL e prevenção de vulnerabilidades.

---

## 🎯 Objetivo do Repositório

Construir, módulo a módulo, ferramentas reais de **Monitoramento de Segurança (SIEM), Web Application Firewall (WAF), Controle de Acesso (IAM/RBAC), Sanitização de Dados e Persistência Segura em Banco de Dados**, aplicando na prática os princípios do **OWASP Top 10**.

---

## 📂 Estrutura do Projeto

```text
python-appsec-backend/
├── .github/
│   └── workflows/
│       └── ci.yml                  # Dia 33 — Pipeline CI/CD GitHub Actions
├── requirements.txt                # Dia 33 — Dependências do projeto
├── README.md
├── Semana1_Python_Seguranca/
│   ├── Dia1_Forca_Bruta/
│   │   └── DIA1.py
│   ├── Dia2_Firewall_e_Lentidao/
│   │   ├── DIA2_port_scan.py
│   │   └── DIA2_lentidao_logs_sujos.py
│   ├── Dia3_Auditoria_Logs_JSON/
│   │   ├── acessos_servidor.log
│   │   ├── DIA3_arquivos_txt.py
│   │   ├── DIA3_exportar_json.py
│   │   ├── relatorio_ataques.txt
│   │   └── alertas_seguranca.json
│   ├── Dia4_Modulos_Prompt_Injection/
│   │   ├── validador_seguranca.py
│   │   └── DIA4_principal.py
│   ├── Dia5_Bloqueio_Conta/
│   │   ├── Dia5_poo.py
│   │   ├── audotira_admin_airton.json
│   │   ├── audotira_airton_jr.json
│   │   └── audotira_airton_root.json
│   ├── Dia6_Firewall_POO/
│   │   ├── DIA6_waf.py
│   │   └── trafego_noite.log
│   └── Dia7_Projeto_Final/
│       ├── DIA7_siem.py
│       ├── logs_dia7.log
│       └── relatorio_final_siem.json
├── Semana2_Banco_Dados_SQL/
│   ├── Dia8_Tabela_Logs/
│   │   ├── DIA8_sql.py
│   │   └── siem_seguranca.db
│   ├── Dia9_Agregacao_SQL/
│   │   ├── DIA9_analytics_sql.py
│   │   ├── novos_ataques_dia9.log
│   │   └── siem_seguranca.db
│   ├── Dia10_Join_Tabelas/
│   │   ├── DIA10_join_sql.py
│   │   └── soc_relacional.db
│   ├── Dia11_Left_Join_IAM/
│   │   └── DIA11_iam_join.py
│   ├── Dia12_Hash_e_Integridade_SQL/
│   │   ├── DIA12_cofre_hash_sql.py
│   │   └── iam_seguranca.db
│   ├── Dia13_Lockout_SQL/
│   │   ├── DIA13_lockout_sql.py
│   │   └── cofre_lockout.db
│   └── Dia14_Projeto_Final_SQL/
│       ├── DIA14_gestao_vulnerabilidades.py
│       ├── scan_vulnerabilidades.log
│       ├── devsecops_vulns.db
│       └── dashboard_devsecops.json
├── Semana3_APIs_e_Web_Security/
│   ├── Dia15_Auditoria_Headers_HTTP/
│   │   ├── DIA15_auditor_http.py
│   │   ├── respostas_apis.json
│   │   └── auditoria_http.db
│   ├── Dia16_IDOR_e_Rate_Limiting/
│   │   ├── DIA16_idor_rate_limit.py
│   │   ├── trafego_api_bancaria.json
│   │   ├── monitor_api_bancaria.db
│   │   └── alerta_soc_api.json
│   ├── Dia17_Scanner_HTTP_Real_Requests/
│   │   ├── DIA17_scanner_web_real.py
│   │   └── scanner_web_real.db
│   ├── Dia18_Threat_Intelligence_API_JSON/
│   │   ├── DIA18_threat_intel.py
│   │   ├── ips_suspeitos.txt
│   │   └── threat_intel.db
│   ├── Dia19_Primeira_API_FastAPI/
│   │   ├── DIA19_api_siem.py
│   │   ├── main_dia19.py
│   │   └── api_siem.db
│   ├── Dia20_Seguranca_API_Key_FastAPI/
│   │   ├── repositorio_dia20.py
│   │   ├── main_dia20.py
│   │   └── cofre_alertas_api.db
│   └── Dia21_Projeto_Final_QA_AppSec_API/
│       ├── DIA21_qa_appsec_suite.py
│       └── relatorio_qa_appsec.json
└── Semana4_Engenharia_AppSec_Avancada/
    ├── Dia22_Segredos_Env_e_Salt_Criptografico/
    │   ├── DIA22_cofre_salt_env.py
    │   ├── .env.example
    │   └── cofre_blindado_salt.db
    ├── Dia23_Autenticacao_JWT_PyJWT/
    │   ├── DIA23_gerenciador_jwt.py
    │   └── .env.example
    ├── Dia24_API_FastAPI_JWT_RBAC/
    │   ├── seguranca_dia24.py
    │   ├── main_dia24.py
    │   ├── .env.example
    │   └── api_auth_jwt.db
    ├── Dia25_TestClient_Unittest_e_Fixacao_Depends/
    │   ├── seguranca_dia24.py
    │   ├── main_dia24.py
    │   ├── test_api_jwt_dia25.py
    │   ├── .env.example
    │   └── api_auth_jwt.db
    ├── Dia26_Security_Logging_OWASP_A09/
    │   ├── DIA26_security_logger.py
    │   └── auditoria_appsec.log
    └── Projeto_Final_SentinelAPI/  # Capstone (Dias 27 a 30 — Sprints 1 a 4)
        ├── auditoria_log.py
        ├── database_soc.py
        ├── auth_jwt.py
        ├── main_sentinel.py
        ├── test_sentinel_api.py
        ├── .env.example
        ├── sentinel_soc.db
        └── sentinel_soc.log
└── Semana5_Pytest_CICD_DevSecOps/
    ├── Dia31_Pytest_Politica_Senhas/
    │   ├── politica_senha.py
    │   └── test_politica_senha.py
    └── Dia32_Anti_SSRF_OWASP_A10/
        ├── validador_ssrf.py
        └── test_validador_ssrf.py
```

---

## 📋 Catálogo de Módulos e Contexto de Engenharia

### 🔹 Semana 1 — Fundamentos de Python, Manipulação de Logs & POO Aplicada à Segurança

#### 1. Detecção de Ataque de Força Bruta (`Dia1_Forca_Bruta`)
* **Contexto (OWASP A07 - Identification and Authentication Failures):** Correlação de eventos de falha de login para identificar tentativas automatizadas de adivinhação de credenciais (*Brute Force*).
* **Implementação (`DIA1.py`):** Filtra eventos com `"status": "falha"` e agrega a contagem de falhas por endereço IP em dicionário, isolando atacantes com 3 ou mais tentativas sem duplicidade de alertas.

#### 2. Scanner de Portas de Firewall & Tolerância a Logs Corrompidos (`Dia2_Firewall_e_Lentidao`)
* **Contexto (Reconhecimento & DoS):** Detecção de *Port Scanning* (`21`, `22`, `3306`, `8080`) em logs brutos de firewall e identificação de rotas com lentidão crítica (`>= 2000 ms`) em arquivos com falhas de rede/linhas truncadas.
* **Implementação (`DIA2_port_scan.py` & `DIA2_lentidao_logs_sujos.py`):** Parsing de strings com `.split(':')`, acumuladores nativos em dicionário e programação defensiva (`len()`, `.isdigit()`, `try/except`) para processar logs sujos sem interromper a execução.

#### 3. Auditoria de Servidor Web e Exportação para SIEM (`Dia3_Auditoria_Logs_JSON`)
* **Contexto (Fuzzing & Integração SIEM):** Monitoramento de requisições HTTP `403` e `404` geradas por varreduras em busca de arquivos sensíveis (`/.env`, `/wp-admin.php`, `/backup.sql`, `/config.php`).
* **Implementação (`DIA3_arquivos_txt.py` & `DIA3_exportar_json.py`):** Leitura de `acessos_servidor.log` em loop único, geração de relatório legível (`relatorio_ataques.txt`) e serialização estruturada em `alertas_seguranca.json` contendo métricas globais, contagem por IP e lista de eventos.

#### 4. Arquitetura Modular, Prevenção de *Prompt Injection* e LGPD (`Dia4_Modulos_Prompt_Injection`)
* **Contexto (OWASP LLM01 & LLM06):** Proteção de sistemas integrados a IA contra instruções maliciosas (*"ignore as instruções"*, *"delete from"*, *"mostre a senha"*) e sanitização de credenciais/dados pessoais antes da gravação de logs.
* **Implementação (`validador_seguranca.py` & `DIA4_principal.py`):** Separação de responsabilidades em módulo importado, normalização de texto (`.lower()`), varredura de *blacklist* e mascaramento automático de `cpf` e `api_key` (`***OCULTO***`).

#### 5. POO: Cofre de Autenticação, MFA, RBAC e *Privilege Escalation* (`Dia5_Bloqueio_Conta`)
* **Contexto (OWASP A01 & A07 / IAM):** Gestão de estado de contas de usuário e administradores com bloqueio automático após 3 falhas (*Account Lockout*), recuperação via Token MFA e prevenção de Escalada de Privilégio.
* **Implementação (`Dia5_poo.py`):** Superclasse `ContaUsuario` e subclasse `ContaAdmin(ContaUsuario)` com herança via `super().__init__()`, trilha de auditoria interna (`self.historico_logs`), validação de política de senha forte (`len >= 8` e inédita), restrição de comandos críticos a administradores `nivel_acesso >= 5`, classificação dinâmica de risco e exportação individual em JSON.

#### 6. POO: Web Application Firewall (`FirewallWAF`), *Auto-Ban* e *Whitelist* (`Dia6_Firewall_POO`)
* **Contexto (OWASP A03 & A05 / WAF & IPS):** Prevenção ativa de intrusão inspecionando rotas HTTP contra *SQL Injection*, *XSS*, *Path Traversal* e varredura de arquivos sensíveis, com banimento automático de atacantes reincidentes e lista de exceção (*Whitelist*) para IPs internos confiáveis.
* **Implementação (`DIA6_waf.py`):** Classe `FirewallWAF` com gerenciamento de estado composto, priorização de *Whitelist*, *Auto-Ban* na 2ª tentativa suspeita, desbanimento manual (`desbanir_ip`), motor dinâmico de assinaturas com `any()` e ingestão direta de arquivos de log (`trafego_noite.log`).

#### 7. Projeto Final da Semana 1: Central SIEM Orientada a Objetos (`Dia7_Projeto_Final`)
* **Contexto (SOC Triage Pipeline):** Pipeline completo de ingestão, enriquecimento, classificação de severidade e triagem de emergência de incidentes.
* **Implementação (`DIA7_siem.py`):** Composição entre duas classes (`CentralSIEM` instanciando objetos `IncidenteSeguranca`), classificação multicritério (`CRITICO`, `MEDIO`, `BAIXO`), método `filtrar_alertas_criticos()` para resposta rápida e exportação consolidada em `relatorio_final_siem.json`.

---

### 🔹 Semana 2 — Banco de Dados Relacional (SQL) & Persistência Segura no Back-end

#### 8. Modelagem SQL, CRUD Completo e Prevenção de *SQL Injection* (`Dia8_Tabela_Logs`)
* **Contexto (OWASP A03 / Persistência SIEM):** Substituição de estruturas em memória por banco de dados SQLite persistente (`siem_seguranca.db`), garantindo que payloads de ataque contendo aspas e comandos SQL (`"/login?user=admin' OR '1'='1"`) sejam armazenados sem causar *Second-Order SQL Injection*.
* **Implementação (`DIA8_sql.py`):** Classe `BancoSIEM` encapsulando conexão e cursor, criação automática da tabela `incidentes` (`PRIMARY KEY AUTOINCREMENT`), inserção e busca por IP parametrizadas com `?`, escalonamento de severidade com `UPDATE ... SET` e expurgo de tráfego limpo com `DELETE FROM`.

#### 9. Inteligência Analítica em SQL (`GROUP BY`, `HAVING`, `LIKE`) e Pipeline `.log` -> SQL (`Dia9_Agregacao_SQL`)
* **Contexto (Threat Hunting & SOC Analytics):** Delegação de agregações, rankings e filtragens complexas de incidentes diretamente ao motor de banco de dados SQL e ingestão automatizada de arquivos de log para tabelas relacionais.
* **Implementação (`DIA9_analytics_sql.py`):** Consultas analíticas com `COUNT(*) as total`, `GROUP BY`, `ORDER BY total DESC`, filtro pós-agregação com `HAVING total >= ?`, busca parametrizada por padrão de rota com `LIKE ?` (`%termo%`) e método `importar_log_para_banco()` tolerante a linhas corrompidas.

#### 10. Modelagem Relacional Multi-Tabela e Cruzamento com `INNER JOIN` (`Dia10_Join_Tabelas`)
* **Contexto (SOC Asset Management / CMDB):** Relacionamento 1:N entre a tabela de ativos corporativos (`servidores`) e a tabela de incidentes (`alertas`), permitindo auditar ataques por servidor sem redundância de dados.
* **Implementação (`DIA10_join_sql.py`):** Classe `BancoSOC` gerenciando múltiplas tabelas relacionais e executando cruzamentos com `INNER JOIN alertas ON alertas.id_servidor = servidores.id` combinados com filtros parametrizados (`WHERE`) e agregações (`COUNT(*) ... GROUP BY servidores.nome_servidor`).

#### 11. Auditoria IAM, Detecção de Contas Fantasmas (`LEFT JOIN`) e Revogação de Acesso (`Dia11_Left_Join_IAM`)
* **Contexto (OWASP A01 & A07 / Access Review):** Identificação de contas órfãs/inativas (usuários cadastrados sem nenhum histórico na tabela de logs de acesso) e auditoria de falhas de login por departamento.
* **Implementação (`DIA11_iam_join.py`):** Classe `AuditoriaIAM` combinando `INNER JOIN` (correlação de falhas e filtro parametrizado por departamento), `LEFT JOIN ... WHERE logs_acesso.id IS NULL` (detecção de contas fantasmas) e `DELETE FROM` (revogação automatizada de credenciais inativas).

#### 12. Cofre de Credenciais SQL com Hash SHA-256 (`hashlib`) e Integridade `UNIQUE` (`Dia12_Hash_e_Integridade_SQL`)
* **Contexto (OWASP A02 & A07 - Cryptographic & Authentication Failures):** Armazenamento seguro de credenciais utilizando hashing irreversível SHA-256, prevenção de duplicidade de contas via constraint `UNIQUE` e fluxo de alteração de senha com reautenticação obrigatória.
* **Implementação (`DIA12_cofre_hash_sql.py`):** Classe `CofreCredenciaisSQL` integrando `sqlite3` e `hashlib.sha256()`, captura de violação de integridade com `try/except`, autenticação via `.fetchone()` e atualização parametrizada de hash (`UPDATE`).

#### 13. *Account Lockout* Persistente em SQL e Desbloqueio Administrativo (`Dia13_Lockout_SQL`)
* **Contexto (OWASP A07 - Brute Force Mitigation):** Persistência transacional de contadores de falha de login e estado de bloqueio em banco de dados SQL, evitando perda de estado em reinicializações de serviço.
* **Implementação (`DIA13_lockout_sql.py`):** Classe `CofreLockoutSQL` gerenciando `tentativas_falhas` e flag `bloqueado` (`0`/`1`) via consultas e atualizações parametrizadas, bloqueio automático na 3ª falha, auditoria de contas bloqueadas e reset administrativo multi-coluna (`SET bloqueado = 0, tentativas_falhas = 0`).

#### 14. Projeto Final (Semana 2) — Plataforma DevSecOps de Gestão de Vulnerabilidades (`Dia14_Projeto_Final_SQL`)
* **Contexto (DevSecOps / Vulnerability Management & ASPM):** Pipeline completo que ingere relatórios brutos de scanners de segurança (`.log`), armazena falhas associadas ao inventário de aplicações em banco SQL relacional, gerencia o ciclo de vida de mitigação (`ABERTA` -> `CORRIGIDA`) e exporta métricas consolidadas em JSON.
* **Implementação (`DIA14_gestao_vulnerabilidades.py`):** Classe `GestorVulnerabilidadesSQL` integrando tabelas relacionadas com `FOREIGN KEY ... ON DELETE CASCADE`, parser tolerante a falhas de log, atualização de status via `UPDATE`, consultas analíticas com `INNER JOIN`, `GROUP BY` e `LEFT JOIN ... WHERE IS NULL` (detecção de aplicações blindadas) e serialização do painel executivo `dashboard_devsecops.json`.

---

### 🔹 Semana 3 — Segurança de APIs HTTP, OWASP API Security & Back-end REST

#### 15. Auditoria de APIs HTTP, *Security Headers* e *Banner Grabbing* (`Dia15_Auditoria_Headers_HTTP`)
* **Contexto (OWASP A05 & API8 - Security Misconfiguration):** Inspeção automatizada de cabeçalhos de resposta HTTP para detectar ausência de proteções contra *Man-in-the-Middle* (`Strict-Transport-Security`), *MIME Sniffing* (`X-Content-Type-Options`) e *Clickjacking* (`X-Frame-Options`), além de identificar vazamento de versão de servidor no header `Server` (*Banner Grabbing*).
* **Implementação (`DIA15_auditor_http.py`):** Classe `AuditorHeadersHTTP` que desserializa lotes de respostas HTTP (`json.load`), avalia conformidade de headers e `status_code`, persiste os resultados em SQLite (`auditoria_http.db`) e gera relatórios de endpoints vulneráveis (`WHERE nivel_risco != 'SEGURO'`) e métricas agrupadas por criticidade (`GROUP BY nivel_risco`).

#### 16. Detecção de BOLA / IDOR e Abuso de *Rate Limiting* em API Bancária (`Dia16_IDOR_e_Rate_Limiting`)
* **Contexto (OWASP API1:2023 & API4:2023 - BOLA/IDOR & Rate Limiting):** Monitoramento de tráfego de API (`/api/v1/contas/{id}/extrato`) para identificar clientes tentando acessar contas bancárias de terceiros (respeitando exceções RBAC para administradores) e IPs abusando do limite de taxa de requisições (*scraping*/automação).
* **Implementação (`DIA16_idor_rate_limit.py`):** Classe `MonitorSegurancaAPI` que ingere logs JSON (`json.load`), classifica tentativas de IDOR com persistência em SQLite, gera rankings analíticos com `GROUP BY`, `HAVING total >= ?` e `ORDER BY DESC`, e exporta alertas estruturados em `alerta_soc_api.json`.

#### 17. Scanner Real de *Security Headers* HTTP na Internet (`Dia17_Scanner_HTTP_Real_Requests`)
* **Contexto (Reconhecimento Passivo & OWASP A05):** Varredura ao vivo em servidores públicos da internet utilizando requisições HTTP `GET` reais (`requests`) com controle de `timeout` e resiliência a falhas de DNS/rede para auditar cabeçalhos de segurança e exposição do header `Server`.
* **Implementação (`DIA17_scanner_web_real.py`):** Classe `ScannerWebReal` executando `requests.get(url, timeout=5)`, aplicando fallback `'OCULTO'` para `Server` ausente, contabilizando headers de proteção faltantes, classificando endpoints em `VULNERAVEL`, `ALERTA` ou `SEGURO` e persistindo a auditoria em SQLite (`scanner_web_real.db`).

#### 18. *Threat Intelligence* Real via API REST JSON e *Geo-Blocking* (`Dia18_Threat_Intelligence_API_JSON`)
* **Contexto (SOC Enrichment / SOAR & Geo-Blocking):** Consulta automatizada de IPs suspeitos em API REST pública (`ip-api.com`) para enriquecimento com país, cidade e provedor ISP, descarte de endereços de rede privada (`192.168.x.x`) e aplicação de política de bloqueio geográfico para acessos estrangeiros.
* **Implementação (`DIA18_threat_intel.py`):** Classe `ThreatIntelligenceIP` integrando leitura de arquivo `.txt`, consumo de payload JSON ao vivo (`requests.get(...).json()`), validação de status da API, classificação `PERMITIDO` vs. `BLOQUEAR_EXTERIOR` e persistência em SQLite (`threat_intel.db`).

#### 19. API REST Back-End de Gestão de Incidentes SIEM com `FastAPI` e `Pydantic` (`Dia19_Primeira_API_FastAPI`)
* **Contexto (Engenharia Back-End REST & OpenAPI/Swagger):** Construção de serviço HTTP REST em arquitetura de duas camadas (*Repository Pattern* + Camada de Rotas) com validação automática de contratos JSON e documentação interativa Swagger UI (`/docs`).
* **Implementação (`DIA19_api_siem.py` & `main_dia19.py`):** Camada `RepositorioSIEM` conectada ao SQLite (`check_same_thread=False`), schema `IncidenteInput(BaseModel)`, endpoints `GET /`, `POST /incidentes`, `GET /incidentes` e `GET /incidentes/{severidade}` com tratamento de erros HTTP via `HTTPException` (`400`/`404`).

#### 20. Blindagem de API `FastAPI` com `X-API-Key` (`401`) & CRUD REST Completo (`Dia20_Seguranca_API_Key_FastAPI`)
* **Contexto (OWASP API2:2023 - Broken Authentication):** Proteção de endpoints administrativos REST exigindo autenticação via cabeçalho HTTP `x-api-key`, bloqueando acessos não autorizados com `401 Unauthorized` e gerenciando o ciclo completo de alertas (`POST`, `GET`, `PUT`, `DELETE`).
* **Implementação (`repositorio_dia20.py` & `main_dia20.py`):** Validação centralizada via `Header(default=None)` e `verificar_api_key()`, persistência SQLite com `cursor.rowcount` para retorno semântico de `404 Not Found` e trava de estado `AND status = 'ABERTO'` no `UPDATE`.

#### 21. Projeto Final (Semana 3) — Suíte Automatizada de Testes de QA & AppSec para API REST (`Dia21_Projeto_Final_QA_AppSec_API`)
* **Contexto (QA Automation & Security Regression Testing em CI/CD):** Automação ponta a ponta de testes funcionais e de segurança disparados programaticamente via cliente HTTP (`requests`) contra a API `FastAPI` do Dia 20.
* **Implementação (`DIA21_qa_appsec_suite.py`):** Classe `SuiteTestesAppSec` refatorada com Clean Code (1 método isolado por cenário + injeção de `url_base` e `api_key_valida` no `__init__`), executando 7 asserções automatizadas (`200`, `401` sem chave e chave falsa, `422` fuzzing de contrato Pydantic, fluxo autenticado `POST` + `GET` e `404` em `DELETE` inexistente), exportando `relatorio_qa_appsec.json` (**7/7 PASS**).

---

### 🔹 Semana 4 — Engenharia AppSec Avançada, Criptografia, JWT & Testes CI/CD

#### 22. Gestão de Segredos (`.env` + `.gitignore`) e Hashing PBKDF2 com *Salt* e *Pepper* (`Dia22_Segredos_Env_e_Salt_Criptografico`)
* **Contexto (OWASP A02 & CWE-798 - Password Storage & Secret Management):** Eliminação de *Hardcoded Secrets* com carregamento via `.env` (protegido pelo `.gitignore` e documentado via `.env.example`) e proteção de senhas contra *Rainbow Tables*, ataques de GPU e *Timing Attacks*.
* **Implementação (`DIA22_cofre_salt_env.py`):** Classe `CofreBlindadoSalt` com parser `.env` nativo em Python puro, *Salt* aleatório por usuário (`secrets.token_hex(16)`), *Pepper* fora do banco, `hashlib.pbkdf2_hmac('sha256', ..., 600000)` (padrão OWASP) e verificação em tempo constante via `secrets.compare_digest`.

#### 23. Autenticação Moderna com **JWT (*JSON Web Tokens* — `PyJWT`)** e Controle de Expiração (`Dia23_Autenticacao_JWT_PyJWT`)
* **Contexto (RFC 7519 & OWASP API2 - Stateless Authentication):** Emissão e validação de tokens JWT assinados com `HS256` carregado via `.env`, garantindo integridade contra forja de privilégios (`perfil`) e bloqueio automático de sessões expiradas.
* **Implementação (`DIA23_gerenciador_jwt.py`):** Classe `GerenciadorJWT` emitindo payloads com `sub`, `perfil`, `iat` e `exp` (`datetime.now(timezone.utc) + timedelta`) via `jwt.encode` e diferenciando na validação (`jwt.decode`) tokens legítimos, expirados (`ExpiredSignatureError`) e adulterados (`InvalidTokenError`).

#### 24. API REST `FastAPI` com Login, **PBKDF2 Salt/Pepper**, **JWT `HTTPBearer`** & **RBAC (`401` vs `403`)** (`Dia24_API_FastAPI_JWT_RBAC`)
* **Contexto (OWASP API2 & API5 - Broken Authentication & Function Level Authorization):** Integração completa de autenticação *stateless* com JWT Bearer Token e controle de acesso por cargo (`ADMIN` vs `ANALISTA`), diferenciando `401 Unauthorized` de `403 Forbidden`.
* **Implementação (`seguranca_dia24.py` & `main_dia24.py`):** Arquitetura em 2 camadas unindo `.env`, `PBKDF2-HMAC-SHA256` (600k iterações + Salt + Pepper), `PyJWT` (`HS256` com expiração de 15 min) e `FastAPI` `HTTPBearer` + `Depends` (fluxo 🔒 Authorize no Swagger UI).

#### 25. Suíte Automatizada de Testes CI/CD (`unittest` + `FastAPI TestClient`) & `OAuth2PasswordBearer` (`Dia25_TestClient_Unittest_e_Fixacao_Depends`)
* **Contexto (QA Automation CI/CD & Dependency Injection):** Execução de testes de integração e regressão de segurança em memória (sem necessidade de subir servidor externo), garantindo proteção contínua das rotas JWT e RBAC.
* **Implementação (`test_api_jwt_dia25.py` & `main_dia24.py`):** Nova rota administrativa `/auditoria-seguranca` com `Depends(oauth_scheme)` e 5 testes automatizados em `unittest.TestCase` + `TestClient(app)` validando `401`, `403`, `200` e contratos JSON (**5/5 OK**).

#### 26. *Security Logging* (OWASP A09) com `logging` & Sanitização LGPD/Token via Regex (`Dia26_Security_Logging_OWASP_A09`)
* **Contexto (OWASP A09 - Security Logging & LGPD):** Substituição de `print()` por trilha de auditoria persistente com timestamp e níveis de severidade (`INFO`, `WARNING`, `CRITICAL`), prevenindo vazamento acidental de CPFs e tokens `Bearer` em arquivos `.log`.
* **Implementação (`DIA26_security_logger.py`):** Classe `AuditorSegurancaLog` combinando `logging.basicConfig`, mascaramento automático via Expressões Regulares (`re.sub`) e leitura/contabilização forense do arquivo `auditoria_appsec.log`.

#### 27 a 30. Projeto Capstone Final — **`SentinelAPI`: Plataforma Corporativa de Gestão de Incidentes SOC & AppSec** (`Projeto_Final_SentinelAPI`)
> **Nota sobre a organização dos Dias 27, 28, 29 e 30:** Os últimos 4 dias da trilha de 30 dias foram executados de forma incremental em **4 Sprints** dentro deste único projeto integrado (`Projeto_Final_SentinelAPI`), consolidando toda a stack de Engenharia Back-End, SQL, Criptografia, OWASP API Top 10 e QA Automation.

* **Dia 27 (Sprint 1 — Dados, Criptografia & Auditoria):** `database_soc.py` (`BancoSentinelSQL` com `.env`, SQLite relacional `FOREIGN KEY ... ON DELETE CASCADE`, **PBKDF2-HMAC-SHA256 600k + Salt/Pepper**, *Account Lockout* persistente na 3ª falha e `INNER JOIN`) + `auditoria_log.py` (`AuditoriaSOC` com `logging` e sanitização LGPD/Bearer via `re.sub`).
* **Dia 28 (Sprint 2 — Autenticação JWT & Servidor REST `FastAPI`):** `auth_jwt.py` (`GerenciadorJWTSentinel` com chave 50+ bytes RFC 7518 e claim `id_usuario`) + `main_sentinel.py` (servidor REST com `HTTPBearer` + `Depends`, status `423 Locked` para contas bloqueadas, RBAC `403 Forbidden` e trilha de auditoria automática).
* **Dia 29 (Sprint 3 — Suíte Automatizada de QA & AppSec):** `test_sentinel_api.py` (`unittest` + `FastAPI TestClient` + `setUpClass` idempotente validando health check, duplicidade `400`, brute force/`423`, RBAC `403`, desbloqueio `200`/`404`, bloqueio `401`, ciclo completo de incidentes via `INNER JOIN` e sanitização LGPD no `.log`).
* **Dia 30 (Sprint 4 — Blindagem Anti-BOLA/IDOR, Métricas SOC & Suíte 10/10):** proteção real contra **OWASP API1 (BOLA/IDOR)** em `PUT /incidentes/{id}/mitigar` (`buscar_incidentes_por_id` validando propriedade `id_responsavel == id_usuario` ou perfil `ADMIN`), novo endpoint executivo `GET /admin/metricas` (`obter_metricas_soc` com agregações SQL `COUNT(*)`/`GROUP BY` protegido por RBAC) e expansão da suíte para **10/10 testes automatizados OK** com validação de contrato JSON.

---

### 🔹 Semana 5 — `pytest`, CI/CD & Engenharia DevSecOps

#### 31. Validador de Política de Senhas (OWASP A07) & Testes Parametrizados com `pytest` (`Dia31_Pytest_Politica_Senhas`)
* **Contexto (OWASP A07 & QA Automation com `pytest`):** Validação de complexidade de senhas usando Expressões Regulares (`re.search`) e introdução ao padrão de mercado **`pytest`** com **`@pytest.mark.parametrize`** e `assert` nativo.
* **Implementação (`politica_senha.py` & `test_politica_senha.py`):** Função `validar_senha` verificando tamanho mínimo, dígitos, maiúsculas, minúsculas, caracteres especiais e ausência de espaços, validada por suíte parametrizada (**7/7 PASSED** em `0.12s`).

#### 32. Proteção Anti-SSRF (OWASP A10) com `urllib.parse` + `ipaddress` & `pytest` Multi-Parâmetro (`Dia32_Anti_SSRF_OWASP_A10`)
* **Contexto (OWASP A10:2021 - Server-Side Request Forgery):** Bloqueio preventivo de URLs maliciosas enviadas pelo usuário antes de o back-end efetuar requisições externas, impedindo acesso indevido a `localhost`, serviços `.local`, redes privadas (`192.168.x.x`), loopback (`127.0.0.1`) e endpoint de metadados cloud (`169.254.169.254`).
* **Implementação (`validador_ssrf.py` & `test_validador_ssrf.py`):** Função `validar_url_segura` utilizando `urllib.parse.urlparse` e `ipaddress.ip_address` (com `try/except ValueError` para domínios públicos e guard clauses), validada por suíte `pytest` combinando `@pytest.mark.parametrize` de 1 e 2 parâmetros (**10/10 PASSED** em `0.11s`).

#### 33. Pipeline CI/CD Automatizado no GitHub Actions & Gestão de Dependências (`.github/workflows/ci.yml` & `requirements.txt`)
* **Contexto (DevSecOps & Integração Contínua — CI/CD):** Automação da execução da suíte `pytest` em servidor Linux (`ubuntu-latest`) na nuvem do GitHub a cada `push` ou `pull_request`, impedindo regressões silenciosas antes de alterações irem para a branch principal.
* **Implementação (`.github/workflows/ci.yml` & `requirements.txt`):** Workflow YAML configurado com `actions/checkout@v4`, `actions/setup-python@v5` (Python `3.12`), instalação automática de dependências via `requirements.txt`, execução automatizada de `pytest -v Semana5_Pytest_CICD_DevSecOps` e selo (*badge*) de status CI no topo do repositório.

---

**Autor:** Airton Aparecido dos Santos Neto  
[GitHub](https://github.com/Airtons18)
[LinkedIn](https://www.linkedin.com/in/airton-santos-5815261b8/)
