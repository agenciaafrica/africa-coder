# AFRICA/CODER (`Africa/Claw`)

Interface web mobile-first estilo Claude com intro animada typewriter `AFRICA/CODER`, streaming SSE, anexos multimodais (fotos, PDFs, código), gerenciador de Skills & Plugins e integração automática com provedores gratuitos (Google Gemini, Groq, OpenRouter e servidor local `llama.cpp`).

## Estrutura
- `public_html/index.html` — Interface completa (`Africa/Claw` / `AFRICA/CODER`).
- `public_html/api.php` — Proxy PHP com streaming SSE e roteamento multi-provedor.
- `scripts/n3on` — CLI e servidor local `llama.cpp` otimizado para CPU.
- `systemd/` — Unidades `llama-server.service` e `n3on-tunnel.service`.
- `deploy/deploy_agenciaafrica.py` — Deploy automatizado via DirectAdmin (`agy-vault`).

## Deploy
```bash
python3 deploy/deploy_agenciaafrica.py
```
