using System;
using System.ComponentModel;
using System.Drawing;
using System.Drawing.Printing;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

public static class DoctorTests {
    [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
    struct DocInfo { public string Title,FileName,DataType; }
    [DllImport("winspool.drv",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern bool OpenPrinter(string name,out IntPtr queue,IntPtr defaults);
    [DllImport("winspool.drv",CharSet=CharSet.Unicode,SetLastError=true)]
    static extern uint StartDocPrinter(IntPtr queue,uint level,ref DocInfo info);
    [DllImport("winspool.drv",SetLastError=true)]
    static extern bool AbortPrinter(IntPtr queue);
    [DllImport("winspool.drv",SetLastError=true)]
    static extern bool ClosePrinter(IntPtr queue);

    // Test the spooler's initial call separately from GDI. Never send content.
    public static string CheckSpool() {
        IntPtr queue=IntPtr.Zero;
        string path=null;
        try {
            path=Path.Combine(Path.GetTempPath(),"PD_spool_"+Guid.NewGuid().ToString("N")+".tmp");
            if(!OpenPrinter("Microsoft Print to PDF",out queue,IntPtr.Zero))
                return "OpenPrinter falhou. "+ErrorText(new Win32Exception(Marshal.GetLastWin32Error()));
            var info=new DocInfo { Title="Printer Doctor - verificar spooler",FileName=path,DataType="RAW" };
            uint job=StartDocPrinter(queue,1,ref info);
            if(job==0) return "StartDocPrinter RAW falhou. "+ErrorText(new Win32Exception(Marshal.GetLastWin32Error()));
            if(!AbortPrinter(queue)) return "Trabalho de diagnóstico criado. Cancelamento não confirmado. "+ErrorText(new Win32Exception(Marshal.GetLastWin32Error()));
            return "StartDocPrinter aceitou o trabalho vazio e o cancelamento. O teste de renderização é independente.";
        } catch(Exception e) { return ErrorText(e); }
        finally {
            if(queue!=IntPtr.Zero) ClosePrinter(queue);
            if(path!=null) try { File.Delete(path); } catch {}
        }
    }
    public static bool ValidAddress(string value) {
        IPAddress addr;
        if(!IPAddress.TryParse(value,out addr) || addr.AddressFamily!=AddressFamily.InterNetwork || addr.ToString()!=value) return false;
        byte[] a=addr.GetAddressBytes();
        return a[3]>0 && a[3]<255 && (a[0]==10 || (a[0]==172 && a[1]>=16 && a[1]<=31) || (a[0]==192 && a[1]==168));
    }
    static void Attr(Stream stream,byte tag,string name,string val) {
        stream.WriteByte(tag);
        foreach(string part in new[]{name,val}) {
            byte[] data=Encoding.ASCII.GetBytes(part);
            stream.WriteByte((byte)(data.Length>>8)); stream.WriteByte((byte)data.Length);
            stream.Write(data,0,data.Length);
        }
    }
    static int Word(Stream s) {
        int a=s.ReadByte(), b=s.ReadByte();
        if(b<0) throw new EndOfStreamException();
        return a*256+b;
    }
    static string Field(Stream s) {
        int size=Word(s); if(size>4096) throw new InvalidDataException();
        byte[] data=new byte[size]; int n=0;
        while(n<size) {
            int got=s.Read(data,n,size-n);
            if(got<1) throw new EndOfStreamException();
            n+=got;
        }
        return Encoding.UTF8.GetString(data);
    }
    public static string ParseModel(Stream s) {
        int version=Word(s);
        if(version<256 || version>514 || Word(s)>255 || Word(s)!=0 || Word(s)!=1) return "";
        for(int i=0;i<100;i++) {
            int tag=s.ReadByte();
            if(tag<0 || tag==3) break;
            if(tag<16) continue;
            string key=Field(s), v=Field(s);
            if(key=="printer-make-and-model" && tag==0x41 && v.Length<=120)
                return Regex.Replace(v,@"[\p{C}\[\]]"," ").Trim();
        }
        return "";
    }
    public static string ReadModel(string ip) {
        if(!ValidAddress(ip)) return "";
        try {
            var req=(HttpWebRequest)WebRequest.Create("http://"+ip+":631/ipp/print");
            req.Method="POST"; req.ContentType="application/ipp";
            req.Proxy=null; req.AllowAutoRedirect=false; req.KeepAlive=false;
            req.Timeout=2700; req.ReadWriteTimeout=2000;
            using(var buf=new MemoryStream()) {
                // IPP Get-Printer-Attributes. No job is created.
                byte[] header={1,1,0,11,0,0,0,1,1}; buf.Write(header,0,header.Length);
                Attr(buf,0x47,"attributes-charset","utf-8");
                Attr(buf,0x48,"attributes-natural-language","en");
                Attr(buf,0x45,"printer-uri","ipp://"+ip+":631/ipp/print");
                Attr(buf,0x44,"requested-attributes","printer-make-and-model");
                buf.WriteByte(3); req.ContentLength=buf.Length;
                using(var body=req.GetRequestStream()) buf.WriteTo(body);
            }
            using(var resp=req.GetResponse())
            using(var s=resp.GetResponseStream()) return ParseModel(s);
        } catch { return ""; }
    }
    public static byte[] NetworkPage(string ip) {
        if(!ValidAddress(ip)) throw new ArgumentException("Endereço inválido.");
        string ps="%!PS-Adobe-3.0\n%%Pages: 1\n%%EndComments\n"+
          "/Helvetica-Bold findfont 20 scalefont setfont\n60 730 moveto (Printer Doctor   /   Teste de rede) show\n"+
          "/Helvetica findfont 13 scalefont setfont\n60 685 moveto (Epson WF-M5899      "+ip+"      TCP 9100) show\n"+
          "60 655 moveto (Esta pagina foi enviada diretamente, sem a fila do Windows.) show\n"+
          "60 625 moveto (Agora teste a fila do Windows no Printer Doctor.) show\n"+
          "60 570 moveto ("+DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss")+") show\nshowpage\n%%EOF\n";
        return Encoding.ASCII.GetBytes(ps);
    }
    public static void Direct(string ip) {
        byte[] payload=NetworkPage(ip);
        using(var c=new TcpClient()) {
            IAsyncResult result=c.BeginConnect(IPAddress.Parse(ip),9100,null,null);
            if(!result.AsyncWaitHandle.WaitOne(3200)) throw new TimeoutException("A Epson não respondeu em 9100.");
            c.EndConnect(result); c.SendTimeout=4000;
            using(var stream=c.GetStream()) {
                stream.Write(payload,0,payload.Length); stream.Flush();
                c.Client.Shutdown(SocketShutdown.Send);
            }
        }
    }
    public static string ErrorText(Exception ex) {
        string result="";
        while(ex!=null) {
            var win=ex as Win32Exception;
            result+=(result.Length>0?" | ":"")+ex.Message+" (0x"+(win==null?ex.HResult:win.NativeErrorCode).ToString("x8")+")";
            ex=ex.InnerException;
        }
        return result.Replace("\r"," ").Replace("\n"," ");
    }
    public static string PrintPage(string name,string kind) {
        bool file=kind=="PDF" || kind=="XPS";
        string path=null;
        try {
            if(file) path=Path.Combine(Path.GetTempPath(),"PD_"+Guid.NewGuid().ToString("N")+"."+kind.ToLowerInvariant());
            using(var doc=new PrintDocument()) {
                doc.PrinterSettings.PrinterName=name;
                if(!doc.PrinterSettings.IsValid) return "FALHA, fila inválida neste perfil.";
                doc.DocumentName="Printer Doctor - "+kind;
                doc.PrintController=new StandardPrintController();
                if(file) { doc.PrinterSettings.PrintToFile=true; doc.PrinterSettings.PrintFileName=path; }
                doc.PrintPage+=delegate(object sender,PrintPageEventArgs e) {
                    using(Font title=new Font("Segoe UI",17,FontStyle.Bold))
                    using(Font info=new Font("Segoe UI",11)) {
                        e.Graphics.DrawString("Printer Doctor   /   Teste pelo Windows",title,Brushes.Black,55,60);
                        e.Graphics.DrawString(name+"\n"+DateTime.Now.ToString("dd/MM/yyyy HH:mm:ss"),info,Brushes.Black,55,125);
                        e.Graphics.DrawString("Confirme a saída desta página no programa.",info,Brushes.Black,55,210);
                    }
                    e.HasMorePages=false;
                };
                doc.Print();
            }
            if(!file) return "A fila aceitou a página. Confira a saída no papel.";
            for(int i=0;i<40;i++) {
                Thread.Sleep(150);
                try {
                    using(var f=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)) {
                        if(f.Length<450) continue;
                        byte[] head=new byte[5]; f.Read(head,0,5);
                        string magic=Encoding.ASCII.GetString(head);
                        if(kind=="PDF" ? magic=="%PDF-" : magic.StartsWith("PK"))
                            return "OK, arquivo virtual gerado ("+f.Length+" bytes).";
                    }
                } catch(IOException) {}
            }
            return "FALHA, arquivo virtual ausente ou incompleto após 6 segundos.";
        } catch(Exception e) { return "FALHA, "+ErrorText(e); }
        finally { if(file && path!=null) try { File.Delete(path); } catch {} }
    }
}
