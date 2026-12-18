using System;
using System.Diagnostics;
using System.IO;
using System.Text.RegularExpressions;
using System.IO.Pipes;
using System.Management.Automation;
using System.Reflection;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using System.Text;
using System.Windows.Forms;

[assembly:AssemblyTitle("Printer Doctor | Rede")]
[assembly:AssemblyProduct("Printer Doctor")]
[assembly:AssemblyVersion("1.2.1.0")]
[assembly:AssemblyFileVersion("1.2.1.0")]

public static class Engine {
    public static bool ValidHost(string value) {
        return value=="-" || Regex.IsMatch(value,@"\A[A-Za-z0-9][A-Za-z0-9-]{0,62}\z");
    }
    static string ResourceText(string key) {
        using(Stream s=typeof(Engine).Assembly.GetManifestResourceStream(key))
        using(var reader=new StreamReader(s,Encoding.UTF8,true)) return reader.ReadToEnd();
    }
    public static bool Admin {
        get {return new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);}
    }
    static bool NeedsAdmin(string op) {return op=="Configurar" || op=="Windows";}
    public static void Stage(string folder) {
        string source=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"PCL6");
        if(!Directory.Exists(source)) throw new FileNotFoundException("Use Driver Epson para obter o PCL6 x64. Instale o driver ou extraia os arquivos principais v2.100.00 para PCL6 ao lado do programa.");
        using(var hash=SHA256.Create()) {
            foreach(var line in ResourceText("PCL6.sha256").Split(new[]{'\r','\n'},StringSplitOptions.RemoveEmptyEntries)) {
                string name=line.Substring(65);
                string file=Path.Combine(folder,name);
                Directory.CreateDirectory(Path.GetDirectoryName(file));
                using(var input=File.OpenRead(Path.Combine(source,name)))
                using(var output=new FileStream(file,FileMode.CreateNew,FileAccess.Write,FileShare.None)) {
                    if(input.Length>25000000) throw new InvalidDataException("Arquivo de driver inesperado.");
                    input.CopyTo(output);
                }
                using(var check=File.OpenRead(file)) {
                    string value=BitConverter.ToString(hash.ComputeHash(check)).Replace("-","");
                    if(!String.Equals(value,line.Substring(0,64),StringComparison.OrdinalIgnoreCase))
                        throw new InvalidDataException("Arquivo PCL6 incompatível. Confira o pacote x64 v2.100.00. "+name);
                }
            }
        }
    }
    public static string Local(string op,string ip,string device="-") {
        if(!ValidHost(device)) throw new ArgumentException("Nome inválido.");
        if(!DoctorTests.ValidAddress(ip)) throw new ArgumentException("Confira o IP da rede local.");
        if(NeedsAdmin(op) && !Admin) throw new UnauthorizedAccessException("É necessário o login de suporte.");
        string staging="";
        var lines=new StringBuilder();
        try {
            if(op=="Configurar") {
                staging=Path.Combine(Path.GetTempPath(),"PD_"+Guid.NewGuid().ToString("N"));
                Directory.CreateDirectory(staging);
            }
            // The only script used is embedded at build time. Arguments remain data.
            using(var shell=PowerShell.Create()) {
                string code="param($act,$address,$folder,$device)\ntry { & {\n"+ResourceText("Doctor.ps1")+
                    "\n} -Action $act -Ip $address -Package $folder -ExpectedHost $device } catch { '[FALHA] ' + [DoctorTests]::ErrorText($_.Exception) + ' | linha ' + $_.InvocationInfo.ScriptLineNumber + ' | ' + $_.FullyQualifiedErrorId }";
                shell.AddScript(code).AddArgument(op).AddArgument(ip).AddArgument(staging).AddArgument(device=="-"?"":device);
                foreach(var item in shell.Invoke()) if(item!=null) lines.AppendLine(item.ToString());
                if(shell.HadErrors && lines.Length==0) foreach(var err in shell.Streams.Error) lines.AppendLine("[FALHA] "+err.ToString());
            }
        } catch(Exception e) { lines.AppendLine("[FALHA] "+DoctorTests.ErrorText(e)); }
        finally {
            if(staging.Length>0) try { Directory.Delete(staging,true); } catch { lines.AppendLine("[ATENÇÃO] Pasta temporária em uso. "+staging); }
        }
        return lines.Length==0?"[FALHA] O mecanismo não devolveu um relatório.":lines.ToString().TrimEnd();
    }
    public static string Execute(string op,string ip,string device) {
        if(!ValidHost(device)) throw new ArgumentException("Nome inválido.");
        if(!DoctorTests.ValidAddress(ip)) throw new ArgumentException("Confira o IP LAN da impressora.");
        if(!NeedsAdmin(op) || Admin) return Local(op,ip,device);
        string id=Guid.NewGuid().ToString("N");
        PipeSecurity rules=new PipeSecurity();
        rules.SetAccessRuleProtection(true,false);
        rules.AddAccessRule(new PipeAccessRule(WindowsIdentity.GetCurrent().User,PipeAccessRights.FullControl,AccessControlType.Allow));
        rules.AddAccessRule(new PipeAccessRule(new SecurityIdentifier(WellKnownSidType.BuiltinAdministratorsSid,null),PipeAccessRights.ReadWrite,AccessControlType.Allow));
        using(var server=new NamedPipeServerStream("PrinterDoctor_"+id,PipeDirection.In,1,PipeTransmissionMode.Byte,PipeOptions.Asynchronous,4096,4096,rules)) {
            var req=new ProcessStartInfo(Application.ExecutablePath,"--suporte "+op+" "+ip+" "+id+" "+device);
            req.UseShellExecute=true; req.Verb="runas";
            var ar=server.BeginWaitForConnection(null,null);
            using(var proc=Process.Start(req)) {
                if(!ar.AsyncWaitHandle.WaitOne(30000)) throw new TimeoutException("O suporte não iniciou. Confira a autorização do Windows.");
                server.EndWaitForConnection(ar);
                using(var rd=new StreamReader(server,Encoding.UTF8)) {
                    var result=rd.ReadToEnd();
                    if(result.Length==0) throw new IOException("Sessão de suporte encerrada sem resultado. Refaça a inspeção.");
                    return result;
                }
            }
        }
    }
    public static int Worker(string[] args) {
        Guid id;
        if(args.Length!=5 || !ValidHost(args[4]) || !Admin || !NeedsAdmin(args[1]) || !DoctorTests.ValidAddress(args[2]) || !Guid.TryParseExact(args[3],"N",out id)) return 2;
        // Write-only channel. The operator cannot send program text or paths to the elevated process.
        using(var pipe=new NamedPipeClientStream(".","PrinterDoctor_"+args[3],PipeDirection.Out,PipeOptions.None,TokenImpersonationLevel.Identification)) {
            pipe.Connect(12000);
            using(var writer=new StreamWriter(pipe,new UTF8Encoding(false))) {
                string trusted=Path.Combine(Environment.SystemDirectory,@"WindowsPowerShell\v1.0\Modules");
                Environment.SetEnvironmentVariable("PSModulePath",trusted);
                writer.Write(Local(args[1],args[2],args[4]));
            }
        }
        return 0;
    }
}
