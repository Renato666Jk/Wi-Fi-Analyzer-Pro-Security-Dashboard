# 📡 Wi-Fi Analyzer Pro — Security Dashboard

> Ferramenta de auditoria de rede em Python (Flask): Radar Sonar de sinal, scanner de câmeras/dispositivos na LAN e auditoria de segurança WPA2/WEP, com exportação de relatórios em CSV.

## 🎯 Objetivo

Ajudar a enxergar e auditar a própria rede: quais redes Wi-Fi estão ao redor, quais dispositivos (incluindo câmeras IP) estão conectados e quais protocolos de segurança representam risco — foco em privacidade, segurança e performance.

## ✨ O que a ferramenta faz

- **Radar Sonar** — visualização animada da proximidade/força das redes Wi-Fi.
- **Scanner de câmeras e dispositivos LAN** — identifica equipamentos na rede local.
- **Auditoria de segurança** — classifica riscos de protocolos Wi-Fi (WPA2/WEP).
- **Identificação de fabricantes** via API a partir do endereço MAC.
- **Relatórios** — exportação dos dados técnicos em CSV.

## 🛠️ Linguagem e tecnologias

| Camada | Tecnologia |
|---|---|
| Backend | Python + Flask (`app.py`, `wifi_analyze.py`) |
| Frontend | HTML5, CSS3 e Chart.js |
| Rede | PyWiFi e Scapy |

> ℹ️ O scan Wi-Fi/LAN real roda localmente (Windows, com PyWiFi/Scapy). No navegador, sem acesso ao hardware de rede, a visualização é limitada/simulada.

## 🚀 Como clonar e rodar

```bash
# HTTPS
git clone https://github.com/Renato666Jk/Wi-Fi-Analyzer-Pro-Security-Dashboard.git

# ou SSH
git clone git@github.com:Renato666Jk/Wi-Fi-Analyzer-Pro-Security-Dashboard.git

cd Wi-Fi-Analyzer-Pro-Security-Dashboard
```

Pré-requisitos: Git e Python 3 (scan real: Windows).

```bash
pip install flask pywifi comtypes win10toast requests
python app.py
```

Depois acesse o endereço local exibido no terminal.

Para atualizar sua cópia local depois: `git pull`.

> ⚠️ Use apenas em redes próprias ou com autorização — auditoria de rede sem permissão pode ser ilegal.

## 👨‍💻 Autor

**Renato Machado** — desenvolvedor full-stack júnior e engenheiro de IA aplicada, de Porto Alegre (RS).

- GitHub: [@Renato666Jk](https://github.com/Renato666Jk)
- LinkedIn: [renatomachado8792](https://www.linkedin.com/in/renatomachado8792)
- Instagram: [@renatomachado199](https://www.instagram.com/renatomachado199)

## 📄 Licença e uso

Projeto autoral de Renato Machado. Uso pessoal/educacional; para uso comercial ou licenciamento, entre em contato com o autor.
