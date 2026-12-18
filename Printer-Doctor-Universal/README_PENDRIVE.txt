========================================================================
  Printer Doctor Universal v1.2.0 - Auditoria, Autoteste e Reparo
  Compativel com TODAS as marcas: Epson, HP, Brother, Canon, Kyocera,
  Ricoh, Samsung, Xerox, Lexmark, Pantum (USB, Rede TCP/IP, IPP, SMB)
========================================================================

COMO COLOCAR NO PENDRIVE:
  Copie a pasta inteira "Epson-Doctor" (ou use o PrinterDoctor.exe direto)
  para o seu pendrive.

COMO USAR EM QUALQUER PC:
  1. Plugue o pendrive na maquina.
  2. Execute "PrinterDoctor.exe" (ou "Iniciar_Epson_Doctor.bat" de reserva).
     - Ja inicia fazendo Inspecao Media + Autoteste REAL silencioso do
       Windows (Microsoft Print to PDF) e seleciona TODAS as correcoes
       necessarias automaticamente (sem checkboxes manuais!).
     - Pede seu Login de Suporte (UAC) somente na hora de corrigir/instalar.

NOVIDADES DA v1.2.0 (FIX STARTDOCPRINTER / 0x00000bbb):
  - Autoteste REAL silencioso via "Microsoft Print to PDF" (.NET PrintDocument)
    logo na auditoria: detecta na hora se o erro StartDocPrinter / 0x00000bbb
    e GLOBAL no subsistema do Windows ou restrito a fila fisica.
  - Reparo profundo de ACLs do Windows 11 (24H2 / 25H2 / Build 26100-26300):
    restaura permissoes de RESTRICTED SERVICES\PrintSpoolerService,
    ALL APPLICATION PACKAGES (AppContainer), CREATOR OWNER, SYSTEM, Admin,
    Users, DefaultSpoolDirectory, C:\Windows\Temp, %TEMP% do operador e
    reinstala Printing-PrintToPDFServices-Features se o PDF continuar falhando.
  - Ativa e le Microsoft-Windows-PrintService/Operational + crashes de
    spoolsv/PrintIsolationHost/printfilterpipelinesvc + Monitores de Terceiros
    + Controlled Folder Access + ultimos Windows Updates (KBs).
  - Validacao REAL de impressao na sessao do operador (ZERO popups falsos de
    "Sucesso" junto com "0x00000bbb"!) com fallback RAW/Direto + oferta 1 clique
    de DISM + SFC /scannow se o subsistema do Windows estiver corrompido.
  - Console PowerShell/CMD persistente (nunca e apagado ao reauditar) e
    gravacao automatica de logs em Relatorios\.
  - Limpeza profunda DriverStore agora encerra PrintIsolationHost/splwow64/
    printfilterpipelinesvc e confere $LASTEXITCODE honestamente.

OS 2 NIVEIS DE INSPECAO:
  [1] Inspecao MEDIA (Rapida, ~5-10s):
      Identifica TODAS as impressoras (nome, driver, USB/IP/WSD, IP real,
      status), testa portas 9100/631/80, checa Spooler, fila travada,
      Windows Protected Print (WPP), Ready Print, PostSPUpgrade (0x000007d1),
      winprint, politicas 0x0000011b/0709/0bcb, USB PnP, PrintService/Admin
      e flags de boot Setup/OOBE.

  [2] Inspecao COMPLETA (Auditoria Total, ~20-45s):
      Tudo da Media + DriverStore (pnputil /enum-drivers), GPO de dominio
      (DeviceInstall\Restrictions), HVCI (Core Isolation), Proxy WinINET vs
      WinHTTP, espaco em C:\, arquivos do Spooler, Firewall, crashes no
      Event Viewer e VARREDURA DA REDE LOCAL (porta 9100 + modelo WebConfig).

ABA 4 - INSTALAR E DEIXAR PRONTA PARA USO FINAL (TODAS AS MARCAS):
  - Detecta automaticamente se o PC esta em DOMINIO AD ou WORKGROUP:
    * Em DOMINIO: prioriza drivers PCL6 / Universal / Class Driver (V4)
      para evitar bloqueios de GPO/WPP e erro 0x000007d1!
    * Em WORKGROUP: permite drivers completos padrao + fallback automatico.
  - Pesquisa e baixa drivers automaticamente via PowerShell/CMD (com
    suporte automatico ao proxy corporativo!):
    1. Cache offline do Pendrive (Drivers\Dominio_PCL6_Universal\,
       Drivers\Padrao_Workgroup\ e Drivers\Cache_Web\)
    2. Catalogo universal editavel (drivers_catalog.json - voce pode
       adicionar links diretos HTTPS de qualquer modelo do cartorio!)
    3. Busca ao vivo no Microsoft Update Catalog (drivers WHQL .cab ->
       extrai .inf com expand.exe e instala silencioso via pnputil!)
    4. Fallback nativo garantido (Microsoft PCL6 Class Driver / Microsoft
       IPP Class Driver) — funciona 100% offline mesmo em Dominio/WPP!
  - Deixa 100% pronta sem precisar mexer em mais nada:
    * Aplica pre-correcoes (WPP, PostSPUpgrade, Spooler)
    * Cria porta limpa (USB ou Standard TCP/IP 9100 com SNMP desativado)
    * Valida sem 0x000007d1 (fallback automatico se o dominio bloquear)
    * Configura Papel A4 + Online + Define como Impressora Padrao +
      envia Pagina de Teste!

BONUS DE EMERGENCIA (BOOT):
  - "Recuperar_Boot_Windows_ShiftF10.bat": use no Shift + F10 caso um PC
    recem-formatado trave em "Nao pode concluir a instalacao do Windows".
