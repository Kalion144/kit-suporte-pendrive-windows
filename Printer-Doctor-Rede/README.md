# Printer Doctor Rede 1.2.1

Ferramenta portátil para investigar problemas de impressão da **Epson WorkForce Pro WF-M5899** no Windows 11 x64. O teste direto usa a rede. O teste da fila passa pelo driver do Windows. A ferramenta registra separadamente a aceitação do envio e a confirmação da página no papel.

## Primeiro uso

1. [Baixe o executável](https://github.com/Kalion144/kit-suporte-pendrive-windows/releases/download/v1.2.1/PrinterDoctor-Rede.exe) e abra na sessão da pessoa que encontra o erro. Use uma rede local autorizada. O aplicativo não tem assinatura de editor.
2. No painel da Epson, procure o **estado da LAN com fios/Wi-Fi**. Copie o IPv4 da LAN para **IP da LAN**. Para reaproveitar uma fila WSD, preencha **Nome LAN** com o nome do dispositivo exibido no painel. Evite o endereço do Wi-Fi Direct.
3. Clique em **Rápida** para consultar as portas, as filas e o PDF ou em **Completa** para incluir XPS, componentes de impressão, atualizações e eventos recentes.
4. Use **Testar rede** para enviar uma página PostScript sem dados do usuário, diretamente por TCP 9100. Confira o endereço antes de autorizar. Se a página não sair ou mostrar comandos, confira a linguagem de rede Auto ou PS e a habilitação de RAW no [manual da Epson](https://files.support.epson.com/docid/cpd6/cpd63500.pdf#page=318).
5. Use **Configurar Epson** para vincular a fila identificada à porta de rede. A ferramenta pede autorização do suporte quando necessário. Confira a linha `[ANTES]` no relatório para recuperar a porta e o driver anteriores, se necessário.
6. Use **Testar fila** e confirme a saída da página. Depois teste o aplicativo que apresentou o problema.

## Driver PCL6 e uso offline

A [licença de software da Epson](https://epson.com.br/softwarelicenseagreement) restringe a redistribuição. A versão pública traz apenas as referências de integridade do pacote. O botão **Driver Epson** abre o [suporte oficial da WF-M5899](https://epson.com.br/Suporte/Impressoras/Impressoras-multifuncionais/Epson-WorkForce/Epson-WorkForce-Pro-WF-M5899/s/SPT_C11CK76201).

- Se o Windows já tem `EPSON WF-M5899 Series PCL6`, o programa reaproveita o driver.
- Para preparar um pendrive, obtenha **PCL6 (arquivos principais) x64 v2.100.00** da Epson. Extraia o pacote `WFM5899_PCL6_Core_X64_210000_AM.exe`. Copie o conteúdo da pasta que contém o INF para uma pasta `PCL6` ao lado do programa. Mantenha todos os arquivos e subpastas.
- O aplicativo confere os hashes dos 71 arquivos da versão compatível e a assinatura do catálogo antes de solicitar a instalação ao Windows. Para outra versão, use o instalador do fabricante.
- Com a impressão protegida ativa ou sem RAW, a configuração tenta usar IPP se o equipamento informar o modelo compatível e não houver uma fila conflitante.

```text
PrinterDoctor-Rede.exe
PCL6/
    E_JFP1CGE.INF
    e_jfp1cge.cat
    WINX64/
    ... demais arquivos do pacote
```

## Como interpretar os resultados

| Resultado | O que investigar |
| --- | --- |
| A página direta saiu e a fila falhou | Porta, driver, preferências da fila e eventos PrintService |
| PDF funciona com suporte e falha na sessão normal | Perfil, permissões, pasta temporária e políticas do usuário |
| PDF falha nos dois contextos | Spooler, porta virtual, drivers e políticas comuns à máquina |
| IP sem resposta | Endereço atual, rede do PC e configuração de protocolos da impressora |

**Verificar Windows** pode iniciar o Spooler parado, adicionar a porta local `PORTPROMPT:` ausente ou criar ou corrigir a fila Microsoft Print to PDF se o driver estiver disponível. Ao abrir o aplicativo normalmente, o teste compara o contexto elevado e o do operador. O programa não exclui filas nem desativa políticas de impressão.

Os [códigos Win32](https://learn.microsoft.com/en-us/windows/win32/debug/system-error-codes--1700-3999-) `0x000007d1` e `0x00000bbb` indicam, respectivamente, driver inválido e ausência da chamada de início do trabalho. Sozinhos, eles não comprovam corrupção do Windows.

O relatório fica em `Relatorios` junto ao aplicativo ou, se o local não permitir escrita, em `%LOCALAPPDATA%\PrinterDoctor\Relatorios`. O arquivo pode incluir nomes de computadores e filas, IPs e caminhos locais. Oculte essas informações antes de publicar uma ocorrência.

## Compilação e testes

No Windows PowerShell 5.1 x64, com .NET Framework 4.8, execute a partir desta pasta.

```powershell
.\Rede\build.ps1
.\Rede\check.ps1
```

Os testes simulam as alterações de filas e portas. Para inspecionar sem abrir a janela, use `PrinterDoctor-Rede.exe --inspecao IP_DA_LAN` ou `--completa IP_DA_LAN`. Substitua o último argumento pelo endereço real. O relatório informa o resultado de cada verificação.
