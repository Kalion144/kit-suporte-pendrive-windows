========================================================================
  Printer Doctor Universal - Auditoria, Drivers Web e Reparo (Pendrive)
  Compativel com TODAS as marcas: Epson, HP, Brother, Canon, Kyocera,
  Ricoh, Samsung, Xerox, Lexmark, Pantum (USB, Rede TCP/IP, IPP, SMB)
========================================================================

COMO COLOCAR NO PENDRIVE:
  Copie a pasta inteira "Epson-Doctor" para o seu pendrive.

COMO USAR EM QUALQUER PC:
  1. Plugue o pendrive na maquina.
  2. Abra a pasta e execute:
     - "Iniciar_Epson_Doctor.bat" (abre na hora; pede seu login de
       suporte/UAC somente quando voce clicar em Corrigir ou Instalar)
     OU
     - "Iniciar_Como_Administrador_Suporte.bat" (ja pede seu login de
       suporte na entrada e preserva usuario e proxy do operador).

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
