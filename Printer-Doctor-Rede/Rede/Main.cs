using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.IO;
using System.Text;
using System.Windows.Forms;

static class Program {
    [STAThread]
    public static int Main(string[] args) {
        try {
            if(args.Length>0 && args[0]=="--suporte") return Engine.Worker(args);
            if(args.Length==2 && (args[0]=="--inspecao" || args[0]=="--completa")) {
                var result=Engine.Local(args[0]=="--completa"?"Completa":"Inspecao",args[1]);
                SessionLog.Append(result);
                return result.Contains("[FALHA]")?1:0;
            }
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            Application.Run(new MainForm());
            return 0;
        } catch(Exception e) {
            if(args.Length==0) MessageBox.Show(DoctorTests.ErrorText(e),"Printer Doctor");
            return 1;
        }
    }
}
public static class SessionLog {
    static string file="Epson_"+DateTime.Now.ToString("yyyyMMdd_HHmmss")+"_"+Process.GetCurrentProcess().Id+".txt";
    public static string Location="";
    public static void Append(string text) {
        foreach(string folder in new[]{AppDomain.CurrentDomain.BaseDirectory,Environment.GetFolderPath(Environment.SpecialFolder.LocalApplicationData)+@"\PrinterDoctor"}) {
            try {
                string dir=Path.Combine(folder,"Relatorios");
                Directory.CreateDirectory(dir);
                string target=Path.Combine(dir,file);
                File.AppendAllText(target,text+"\r\n",Encoding.UTF8);
                Location=target;
                return;
            } catch {}
        }
        Location="";
    }
}
public class MainForm:Form {
    readonly Color ink=Color.FromArgb(21,42,65), sky=Color.FromArgb(234,242,252),
        blue=Color.FromArgb(24,83,165), muted=Color.FromArgb(78,96,116),
        teal=Color.FromArgb(0,104,91), warn=Color.FromArgb(147,69,9);
    TextBox ip=new TextBox(), device=new TextBox();
    RichTextBox log=new RichTextBox();
    Label status,saveState;
    TableLayoutPanel controls,actions;
    bool busy=false;
    string direct="",windows="",pdfResult="";
    Button repair;
    static Font Face(float pt,bool bold=false) { return new Font("Segoe UI",pt,bold?FontStyle.Bold:FontStyle.Regular); }
    TableLayoutPanel Row(params float[] weights) {
        var p=new TableLayoutPanel { Dock=DockStyle.Fill,Margin=Padding.Empty,Padding=Padding.Empty,ColumnCount=weights.Length,RowCount=1 };
        p.RowStyles.Add(new RowStyle(SizeType.Percent,100));
        foreach(float w in weights) p.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,w));
        return p;
    }
    Label TextLine(string value,float size,Color color,bool bold=false) {
        return new Label { Text=value,Font=Face(size,bold),ForeColor=color,TextAlign=ContentAlignment.MiddleLeft,
            Dock=DockStyle.Fill,Margin=Padding.Empty,UseMnemonic=false,AutoEllipsis=true };
    }
    Button Btn(string value,string op,Color bg,Color fg) {
        var b=new Button {Text=value,Font=Face(10,true),BackColor=bg,ForeColor=fg,FlatStyle=FlatStyle.Flat,Cursor=Cursors.Hand,
            Dock=DockStyle.Fill,Margin=new Padding(0,4,9,4),UseVisualStyleBackColor=false};
        b.FlatAppearance.BorderSize=0;
        b.Click+=delegate { StartOp(op); };
        return b;
    }
    public MainForm() {
        Text="Printer Doctor  •  Rede 1.2.1";
        Icon=Icon.ExtractAssociatedIcon(Application.ExecutablePath);
        AutoScaleDimensions=new SizeF(96,96); AutoScaleMode=AutoScaleMode.Dpi;
        StartPosition=FormStartPosition.CenterScreen;
        BackColor=Color.White; ForeColor=ink; Font=Face(10);
        ClientSize=new Size(944,618); MinimumSize=new Size(768,510);
        var root=new TableLayoutPanel { Dock=DockStyle.Fill,ColumnCount=1,RowCount=8,Padding=new Padding(22,11,14,10),AutoScroll=true };
        root.ColumnStyles.Add(new ColumnStyle(SizeType.Percent,100));
        foreach(int h in new[]{57,47,49,58,45,0,40,22}) root.RowStyles.Add(new RowStyle(h==0?SizeType.Percent:SizeType.Absolute,h==0?100:h));
        Controls.Add(root);
        var header=Row(48,30,22);
        header.Controls.Add(TextLine("Printer Doctor   /   Rede",18,ink,true));
        var model=TextLine("Epson WF-M5899",10,blue,true);
        model.TextAlign=ContentAlignment.MiddleRight; model.Padding=new Padding(0,0,10,0); header.Controls.Add(model);
        header.Controls.Add(Btn("Driver Epson","Driver",sky,blue));
        root.Controls.Add(header,0,0);
        controls=Row(10,20,12,20,17,21);
        controls.Controls.Add(TextLine("IP da LAN",10,muted,true));
        ip.AccessibleName="IPv4 da rede cabeada"; ip.Font=Face(10);
        ip.Anchor=AnchorStyles.Left|AnchorStyles.Right; ip.Margin=new Padding(0,0,16,0);
        ip.TextChanged+=delegate { direct=windows=pdfResult=""; SetStatus("Faça uma inspeção do endereço informado.",ink); };
        controls.Controls.Add(ip);
        controls.Controls.Add(TextLine("Nome LAN",9,muted,true));
        device.AccessibleName="Nome do dispositivo no painel (opcional)";
        device.Anchor=AnchorStyles.Left|AnchorStyles.Right;
        device.MaxLength=63; device.Margin=new Padding(0,0,12,0);
        device.TextChanged+=delegate { direct=windows=pdfResult=""; SetStatus("Confira o IP e o nome da Epson. Clique em Rápida para iniciar.",ink); };
        controls.Controls.Add(device);
        controls.Controls.Add(Btn("Rápida","Inspecao",sky,blue));
        controls.Controls.Add(Btn("Completa","Completa",sky,blue));
        root.Controls.Add(controls,0,1);
        actions=Row(30,40,30);
        actions.Controls.Add(Btn("1   Testar rede","Direta",blue,Color.White));
        actions.Controls.Add(Btn("2   Configurar Epson","Configurar",teal,Color.White));
        actions.Controls.Add(Btn("3   Testar fila","Fila",blue,Color.White));
        root.Controls.Add(actions,0,2);
        status=TextLine("Digite o IP da LAN, informe o nome do dispositivo se houver uma fila WSD e clique em Rápida.",10,ink,true);
        status.BackColor=Color.FromArgb(243,246,249); status.Margin=new Padding(0,8,9,2); status.Padding=new Padding(12,0,8,0);
        root.Controls.Add(status,0,3);
        var bar=Row(66,34);
        bar.Controls.Add(TextLine("Relatório da sessão",11,ink,true));
        repair=Btn("Verificar Windows","Windows",sky,blue); bar.Controls.Add(repair);
        root.Controls.Add(bar,0,4);
        log.ReadOnly=true; log.DetectUrls=false; log.Dock=DockStyle.Fill; log.WordWrap=true;
        log.Font=new Font("Consolas",10); log.BackColor=Color.FromArgb(21,39,57);log.ForeColor=Color.FromArgb(234,241,251);
        log.BorderStyle=BorderStyle.None; log.Margin=new Padding(0,2,9,4);
        root.Controls.Add(log,0,5);
        var footer=Row(46,23,31);
        footer.Controls.Add(TextLine("Os testes físicos pedem confirmação.",9,muted));
        footer.Controls.Add(Btn("Copiar texto","Copiar",sky,blue));
        footer.Controls.Add(Btn("Abrir relatório","Abrir",sky,blue));
        root.Controls.Add(footer,0,6);
        saveState=TextLine("O relatório é salvo automaticamente.",9,muted);
        root.Controls.Add(saveState,0,7);
        Shown+=delegate {
            var bounds=Screen.FromControl(this).WorkingArea;
            if(Height>bounds.Height || Width>bounds.Width) {
                MinimumSize=new Size(0,0);root.AutoScrollMinSize=new Size(740*DeviceScale()/96,460*DeviceScale()/96);WindowState=FormWindowState.Maximized;
            }
            ip.Focus();
        };
        FormClosing+=delegate(object s,FormClosingEventArgs e) {
            if(busy && e.CloseReason==CloseReason.UserClosing) {
                e.Cancel=true; SetStatus("Aguarde a operação terminar antes de fechar.",warn);
            }
        };
    }
    int DeviceScale() { using(var g=CreateGraphics()) return (int)g.DpiX; }
    void SetStatus(string s,Color c) {status.Text=s;status.ForeColor=c;}
    void Write(string text) {
        SessionLog.Append(text);
        saveState.Text=SessionLog.Location==""?"Não foi possível salvar. Use Copiar texto.":"Salvo em "+SessionLog.Location;
        string[] lines=text.Replace("\r","").Split('\n');
        foreach(string line in lines) {
            log.SelectionStart=log.TextLength;
            log.SelectionColor=(line.Contains("FALHA") || line.StartsWith("[BLOQUEIO]"))?Color.FromArgb(255,161,144):
                line.StartsWith("[ATENÇÃO]")?Color.FromArgb(255,207,127):
                line.StartsWith("[PRÓXIMO]") || line.StartsWith("[CONFIGURADA]") || line.Contains("OK, arquivo")?Color.FromArgb(111,227,202):
                line.StartsWith("──")?Color.FromArgb(141,198,255):log.ForeColor;
            log.AppendText("  "+line+"\n");
        }
        log.SelectionStart=log.TextLength;log.ScrollToCaret();
    }
    void LockControls(bool locked) {
        busy=locked;controls.Enabled=actions.Enabled=repair.Enabled=!locked;
    }
    bool Confirm(string question) {
        return MessageBox.Show(this,question,"Printer Doctor",MessageBoxButtons.YesNo,MessageBoxIcon.Question,MessageBoxDefaultButton.Button2)==DialogResult.Yes;
    }
    void StartOp(string op) {
        try {
            if(op=="Driver") {
                Process.Start(new ProcessStartInfo("https://epson.com.br/Suporte/Impressoras/Impressoras-multifuncionais/Epson-WorkForce/Epson-WorkForce-Pro-WF-M5899/s/SPT_C11CK76201") { UseShellExecute=true });
                SetStatus("Instale o PCL6 x64 ou extraia os arquivos principais v2.100.00 na pasta PCL6 ao lado do programa.",ink);
                return;
            }
            if(op=="Copiar") { if(log.TextLength>0) Clipboard.SetText(log.Text); return; }
            if(op=="Abrir") {
                if(File.Exists(SessionLog.Location)) Process.Start(Path.Combine(Environment.SystemDirectory,"notepad.exe"),"\""+SessionLog.Location+"\"");
                else SetStatus("Ainda não há arquivo salvo. Use Copiar texto.",warn);
                return;
            }
            if(busy) return;
            string address=ip.Text.Trim();
            if(!DoctorTests.ValidAddress(address)) { SetStatus("Informe o IPv4 privado indicado no painel da Epson.",warn);return; }
            string host=device.Text.Trim();
            if(host=="") host="-";
            if(!Engine.ValidHost(host)) { SetStatus("Confira o nome do dispositivo. Use letras, números e hífens.",warn);return; }
            string check="Confira no painel da WF-M5899 se o nome "+(host=="-"?"do dispositivo":host)+" corresponde ao IP da LAN "+address+".\n\n";
            if(op=="Direta" && !Confirm(check+"Enviar uma página PostScript diretamente pela porta 9100, sem usar o driver do Windows?")) return;
            if(op=="Fila" && !Confirm(check+"Enviar uma página pela fila do Windows no perfil atual?")) return;
            if(op=="Configurar" && !Confirm(check+"Vincular a fila desta Epson à rede? Se necessário, o programa instalará o driver x64 da pasta PCL6 e a porta TCP/IP ou usará IPP compatível. Pode pedir login de suporte. Nenhuma fila será excluída.")) return;
            if(op=="Windows" && !Confirm("Comparar a impressão em PDF nos perfis de suporte e atual? O programa poderá iniciar o Spooler, restaurar PORTPROMPT: e criar ou corrigir a fila Microsoft Print to PDF. Não altera políticas nem apaga trabalhos.")) return;
            string title=op=="Inspecao"?"Inspeção rápida":op=="Completa"?"Inspeção completa":op=="Direta"?"Teste de rede":op=="Configurar"?"Configuração da Epson":op=="Windows"?"Verificação do Windows":"Teste da fila";
            LockControls(true);
            Write("── "+DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss")+"   "+title+"   /   "+address);
            SetStatus(title+" em andamento. "+(op=="Windows"||op=="Configurar"?"Aguarde a autorização do Windows e o retorno do suporte.":"Aguarde o resultado."),blue);
            var bg=new BackgroundWorker();
            bg.DoWork+=delegate(object sender,DoWorkEventArgs e) {
                string report=Engine.Execute(op,address,host);
                if(op=="Windows") {
                    if(!Engine.Admin) report+="\r\n[OPERADOR] Nova inspeção sem elevação\r\n"+Engine.Local("Inspecao",address);
                    else report+="\r\n[ATENÇÃO] Aplicativo já elevado. Abra normalmente para comparar com o operador.";
                }
                e.Result=report;
            };
            bg.RunWorkerCompleted+=delegate(object sender,RunWorkerCompletedEventArgs e) {
                try {
                    string report=e.Error==null?(string)e.Result:"[FALHA] "+DoctorTests.ErrorText(e.Error);
                    Write(report);
                    Finish(op,report);
                } finally {LockControls(false);bg.Dispose();}
            };
            bg.RunWorkerAsync();
        } catch(Exception ex) {LockControls(false);SetStatus(ex.Message,warn);Write("[FALHA] "+DoctorTests.ErrorText(ex));}
    }
    void Finish(string op,string report) {
        string next="Inspeção concluída. Consulte os detalhes abaixo.";
        foreach(string line in report.Replace("\r","").Split('\n')) {
            if(line.StartsWith("[PRÓXIMO] ")) next=line.Substring(10);
            if(line.StartsWith("[PDF] ")) pdfResult=line;
        }
        if(report.Contains("[FALHA]")) {
            if(op=="Fila" && direct=="sim") {
                const string finding="A rede imprimiu diretamente. A fila falhou. Confira o driver e use Verificar Windows.";
                Write("[ANÁLISE] "+finding); SetStatus(finding,warn);return;
            }
            SetStatus("A operação falhou ou foi cancelada. Confira a linha de falha no relatório.",warn);return;
        }
        if(op=="Configurar") {
            windows="";
            SetStatus("Configuração conferida. Use Testar fila e confirme a saída no papel.",teal);return;
        }
        if(op=="Direta" || op=="Fila") {
            var answer=MessageBox.Show(this,"A página saiu corretamente da Epson?\n\nSe estiver aguardando a impressão, escolha Cancelar para deixar o resultado em aberto.","Conferir o papel",MessageBoxButtons.YesNoCancel,MessageBoxIcon.Question,MessageBoxDefaultButton.Button3);
            string res=answer==DialogResult.Yes?"sim":answer==DialogResult.No?"não":"pendente";
            if(op=="Direta") direct=res; else windows=res;
            Write("[PAPEL] "+(op=="Direta"?"Rede direta":"Fila do Windows")+" | página correta = "+res+".");
            if(op=="Fila" && windows=="sim") { SetStatus("Impressão pela fila do Windows confirmada no papel.",teal);return; }
            next=res=="pendente"?"Envio registrado. A saída em papel ainda não foi confirmada.":
                op=="Direta" && res=="sim"?"A rede imprimiu. Configure a Epson e teste a fila do Windows.":
                op=="Direta"?"Confira o painel, o papel e a linguagem de rede Auto ou PS. O envio TCP não confirma a impressão.":
                direct=="sim"?"A rede imprimiu, mas a fila falhou. Use Verificar Windows para comparar os perfis.":
                "Saída não confirmada. Confira a fila e o painel da Epson.";
            SetStatus(next,res=="sim"?teal:warn);return;
        }
        if(op=="Windows" && Engine.Admin) { SetStatus("Verificação feita como administrador. Abra normalmente para comparar com o operador.",warn);return; }
        if(op=="Windows" && report.Contains("[OPERADOR]")) {
            string support=report.Substring(0,report.IndexOf("[OPERADOR]"));
            if(support.Contains("[PDF] OK,") && pdfResult.Contains("FALHA")) {
                next="PDF funciona com suporte e falha no usuário. Verifique o perfil, as permissões e as políticas aplicadas.";
            } else if(support.Contains("[PDF] FALHA") && pdfResult.Contains("FALHA")) {
                next="PDF falhou nos dois contextos. Confira eventos e políticas locais antes de considerar uma reinstalação.";
            } else if(pdfResult.Contains("OK,")) next="PDF gerado no perfil atual. Agora teste a fila da Epson.";
            Write("[COMPARAÇÃO] "+next);
        }
        SetStatus(next,next.Contains("Sem conexão") || report.Contains("FALHA")?warn:ink);
    }
}
