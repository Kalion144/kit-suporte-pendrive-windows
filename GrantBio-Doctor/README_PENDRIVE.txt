====================================================================
  GrantBio Doctor - Ferramenta Portatil de Manutencao (Pendrive)
====================================================================

COMO COLOCAR NO PENDRIVE:
  Copie a pasta inteira "GrantBio-Diagnostico" para o seu pendrive.

COMO USAR EM QUALQUER COMPUTADOR DO CARTORIO:
  1. Plugue o pendrive no computador com problema no Grant Bio.
  2. Abra a pasta "GrantBio-Diagnostico" no pendrive.
  3. Clique duas vezes em:
     - "Iniciar_Diagnostico_GrantBio.bat"
       (Abre na hora, sem precisar de senha de admin. Se precisar de
        permissao elevada para alguma acao, basta clicar no botao
        "Login Suporte (Admin/UAC)" dentro do programa — ele abre a
        tela de login do Windows e aguarda voce liberar.)
     OU
     - "Iniciar_Como_Administrador_Suporte.bat"
       (Ja pede o login de suporte/UAC na abertura e preserva
        automaticamente o perfil e o proxy do operador logado.)

O QUE O PROGRAMA VERIFICA AUTOMATICAMENTE:
  - Instalacao e versao do Grant Bio (BioCaptureApp) + arquivo .lic
  - Comparacao com a versao mais recente na CDN oficial da Lacuna
  - Leitura automatica do log BioCaptureAppYYYYMM.log
  - IPv4, Gateway e Proxy do operador (WinINET e WinHTTP)
  - Teste de conexao TCP DIRETA (sem proxy) para Neurotechnology:
      * pserver.neurotechnology.com (portas 80 e 24030)
      * pserver2.neurotechnology.com (portas 80 e 24030)
      * licensing.neurotechnology.com (porta 443)
      * POST /cgi-bin/diag.cgi direto vs via proxy
  - Processos travados (CaptureApp.exe / Grant Bio.exe)
  - Data e Hora do Windows (detecta relogio defasado que derruba SSL)
  - Leitor Biometrico USB (detecta Nitgen, Futronic, SecuGen, etc.)
  - Event Viewer e servicos (em Modo Administrador)

RELATORIOS SALVOS NO PENDRIVE:
  Ao clicar em "Salvar Relatorio Pendrive", o arquivo .txt completo e
  salvo automaticamente em:  Relatorios\Diag_<MAQUINA>_<DATA>.txt
