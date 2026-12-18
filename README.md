# Kit Suporte Pendrive (Windows 10 / 11)

Ferramentas portáteis (zero instalação, 64-bit) desenvolvidas para manutenção em campo direto do pendrive — com interface gráfica nativa Windows, execução via PowerShell/CMD e suporte controlado a **Login de Suporte / Administrador (UAC)** preservando perfil e proxy do operador logado.

## Download Rápido (1 clique)

Baixe os pacotes prontos na aba **[Releases (v1.2.0 — Última Versão)](https://github.com/Kalion144/kit-suporte-pendrive-windows/releases/latest)**:

- **`Kit_Pendrive_Suporte_Completo.zip`** — Kit completo com as duas ferramentas (`PrinterDoctor.exe` + `GrantBioDoctor.exe`)
- **`Printer-Doctor-Universal.zip`** — Somente o Printer Doctor Universal
- **`PrinterDoctor.exe`** — Executável portátil direto (64-bit)
- **`GrantBioDoctor.exe`** — Executável portátil direto (64-bit)

---

## 1. Printer Doctor Universal (`Printer-Doctor-Universal/`)

Compatível com **todas as marcas de impressoras** (Epson, HP, Brother, Canon, Kyocera, Ricoh, Samsung, Xerox, Lexmark, Pantum — USB, TCP/IP, WSD, IPP e Compartilhada).

### Principais recursos (`v1.2.0`)
- **Seleção 100% automática (modo 1 clique):** sem caixinhas manuais; mantém **apenas 1 impressora física limpa** (remove duplicadas, WSD instáveis e filas fantasmas sem tocar na *Fila de Impressão da Raiz*).
- **Autoteste real do subsistema Windows (`Microsoft Print to PDF`) + diagnóstico profundo de `StartDocPrinter` / `0x00000bbb`:**
  - Testa silenciosamente a impressão via `.NET PrintDocument` no `Microsoft Print to PDF` logo na inspeção, distinguindo na hora corrupção global do Windows 11 vs. problema local do driver/porta.
  - Restaura ACLs completas do Windows 11 (`24H2`/`25H2`/`Build 26100–26300`), incluindo **`RESTRICTED SERVICES\PrintSpoolerService`**, **`ALL APPLICATION PACKAGES`** (AppContainer / Bloco de Notas MSIX), `CREATOR OWNER`, `SYSTEM`, `Administrators`, `Users`, `DefaultSpoolDirectory`, `C:\Windows\Temp` e `%TEMP%` do operador.
  - Reinstala automaticamente o recurso `Printing-PrintToPDFServices-Features` se o PDF continuar falhando e ativa/lê **`Microsoft-Windows-PrintService/Operational`**, crashes de `spoolsv`/`PrintIsolationHost`/`printfilterpipelinesvc`, Monitores de Terceiros, Acesso a Pastas Controlado (Defender) e últimos Windows Updates (KBs).
  - Valida a impressão real programaticamente na sessão do operador (zero popups contraditórios de "Sucesso" + `0x00000bbb`), com fallback automático RAW/Direto e oferta em 1 clique de `DISM + SFC /scannow`.
  - **Console persistente** (nunca apagado ao reauditar) + gravação automática de logs em `Relatorios/`.
- **2 níveis de inspeção:**
  - **Média (Rápida, ~5–10s):** autoteste PDF, todas as impressoras (nome, driver, USB/TCP-IP/WSD, IP real, status, portas `9100`/`631`/`80`), Spooler/fila, **Windows Protected Print (WPP)**, **Windows Ready Print**, **`PostSPUpgrade` (`0x000007d1`)**, `winprint`, `DefaultSpoolDirectory`, `PrintService/Admin` + `Operational`, crashes e flags de boot `Setup/OOBE`.
  - **Completa (Auditoria Total):** tudo da Média + `DriverStore` (`pnputil`), GPOs (`DeviceInstall\Restrictions`), HVCI (Isolamento de Núcleo), últimos KBs, espaço em disco e **varredura da rede local na porta 9100** descobrindo IP e modelo.
- **Detecção automática de Domínio AD vs. Workgroup (`PartOfDomain`):** prioriza drivers compatíveis com domínio (`PCL6 / Universal / V4 / Class Driver`) para evitar `0x000007d1` e bloqueios por GPO.
- **Pesquisa e download automático de drivers pela web via PowerShell/CMD** (com suporte a proxy corporativo e cache offline automático no pendrive em `Drivers/Cache_Web/`), consultando `drivers_catalog.json` e o **Microsoft Update Catalog (WHQL)**.
- **Instalação e preparo completo para uso final:** pré-correções, porta limpa (`USB` ou `Standard TCP/IP 9100` com SNMP desativado), fallback automático para `Microsoft PCL6/IPP Class Driver` se o domínio bloquear, papel **A4**, **Online**, **Impressora Padrão** e **Página de Teste**.
- **Backup automático `.reg`** em `Backups/` antes de alterar o Registro.
- **Bônus WinRE:** `Recuperar_Boot_Windows_ShiftF10.bat` para recuperar boot travado em *"Não pode concluir a instalação do Windows"* via `Shift + F10`.

---

## 2. GrantBio Doctor (`GrantBio-Doctor/`)

Diagnóstico e reparo portátil para **Grant Bio / BioCaptureApp (e-Notariado / Neurotechnology)**:
- Verifica instalação, versão local vs. CDN oficial da Lacuna, arquivo `.lic`, `FScanners.zip` e interpreta automaticamente o log `BioCaptureAppYYYYMM.log`.
- Testa conectividade **TCP direta (sem proxy)** vs. **via proxy corporativo** para `pserver.neurotechnology.com`, `pserver2.neurotechnology.com` e `licensing.neurotechnology.com`, identificando na hora bloqueios de firewall/gateway e gerando a mensagem pronta para o TI com IP, gateway e portas exatas.
- Encerra processos travados, limpa cache temporário, sincroniza relógio do Windows e salva relatório completo `.txt` no pendrive.

---

## Como usar no Pendrive
1. Extraia o `.zip` da Release na raiz do pendrive.
2. Em qualquer PC Windows 10/11, execute **`PrinterDoctor.exe`** ou **`GrantBioDoctor.exe`** (se o SmartScreen avisar na 1ª vez, clique em *Mais informações → Executar assim mesmo*, ou use o `.bat` de reserva).
3. Quando precisar de permissão elevada, o programa solicita o **UAC / Login de Suporte** e aguarda você liberar para continuar automaticamente.
