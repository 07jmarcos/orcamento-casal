# Orçamento do Casal

Web app (PWA) de controle de gastos do casal, instalável no iPhone.

**Privacidade:** este repositório contém só o código do app, sem nenhum dado.
Os dados ficam num repositório **privado** separado, sempre criptografados no próprio
celular (AES-256-GCM, chave derivada da senha do casal com PBKDF2-SHA256 / 600 mil iterações).
A senha nunca sai do aparelho; nem o GitHub consegue ler os dados. Os nomes dos arquivos
também são opacos (HMAC-SHA256).
