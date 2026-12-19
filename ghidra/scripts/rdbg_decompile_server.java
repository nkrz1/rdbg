//@category rdbg
import java.io.BufferedReader;
import java.io.FileWriter;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.DataType;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;
import ghidra.program.model.symbol.Symbol;
import ghidra.program.model.symbol.SymbolIterator;
import ghidra.program.model.symbol.SymbolType;

public class rdbg_decompile_server extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 1) {
            throw new IllegalArgumentException("usage: rdbg_decompile_server <ready_file>");
        }
        String readyFile = args[0];
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        try (ServerSocket server =
                new ServerSocket(0, 1, InetAddress.getLoopbackAddress())) {
            int port = server.getLocalPort();
            try (FileWriter writer = new FileWriter(readyFile)) {
                writer.write(Integer.toString(port));
            }
            try (Socket socket = server.accept()) {
                BufferedReader in = new BufferedReader(
                        new InputStreamReader(socket.getInputStream(), StandardCharsets.UTF_8));
                OutputStream out = socket.getOutputStream();
                String line;
                while ((line = in.readLine()) != null) {
                    line = line.trim();
                    if (line.isEmpty()) {
                        continue;
                    }
                    if (line.equalsIgnoreCase("QUIT")) {
                        break;
                    }
                    try {
                        if (line.equalsIgnoreCase("PDBINFO")) {
                            send(out, "OK", buildPdbInfo());
                            continue;
                        }
                        long start = System.currentTimeMillis();
                        String code = decompileAddr(decomp, line);
                        long elapsed = System.currentTimeMillis() - start;
                        send(out, "OK", code);
                        println("rdbg_decompile_server: " + line + " " + code.length()
                                + " chars in " + elapsed + " ms");
                    } catch (Exception e) {
                        String msg = e.getMessage() == null ? e.toString() : e.getMessage();
                        send(out, "ERR", msg.replace('\n', ' ').replace('\r', ' '));
                    }
                }
            }
        } finally {
            decomp.dispose();
        }
    }

    private String buildPdbInfo() {
        StringBuilder sb = new StringBuilder();
        SymbolIterator it = currentProgram.getSymbolTable().getAllSymbols(true);
        int count = 0;
        while (it.hasNext() && count < 20000) {
            Symbol sym = it.next();
            String name = sym.getName();
            if (name == null || name.isEmpty() || sym.isExternal()) {
                continue;
            }
            if (name.startsWith("LAB_") || name.startsWith("SUB_") || name.startsWith("DAT_")
                    || name.startsWith("UNK_") || name.startsWith("s_")) {
                continue;
            }
            SymbolType type = sym.getSymbolType();
            if (!type.equals(SymbolType.FUNCTION) && !type.equals(SymbolType.LABEL)) {
                continue;
            }
            Address addr = sym.getAddress();
            if (addr == null || addr.getOffset() == 0) {
                continue;
            }
            sb.append("S\t").append(Long.toHexString(addr.getOffset())).append('\t')
                    .append(name.replace('\t', ' ')).append('\t').append(type.toString())
                    .append('\n');
            count++;
        }
        java.util.Iterator<DataType> dit = currentProgram.getDataTypeManager().getAllDataTypes();
        while (dit.hasNext()) {
            DataType dt = dit.next();
            String path = dt.getPathName();
            if (path == null || !path.contains(".pdb")) {
                continue;
            }
            String name = dt.getName();
            if (name == null || name.isEmpty()) {
                continue;
            }
            sb.append("T\t").append(name.replace('\t', ' ')).append('\t')
                    .append(path.replace('\t', ' ')).append('\n');
        }
        return sb.toString();
    }

    private String decompileAddr(DecompInterface decomp, String hex) throws Exception {
        if (hex.startsWith("0x") || hex.startsWith("0X")) {
            hex = hex.substring(2);
        }
        Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(hex);
        FunctionManager fm = currentProgram.getFunctionManager();
        Function func = fm.getFunctionAt(addr);
        if (func == null) {
            func = fm.getFunctionContaining(addr);
        }
        if (func == null) {
            disassemble(addr);
            func = createFunction(addr, null);
        }
        if (func == null) {
            throw new IllegalStateException("no function at " + addr);
        }
        DecompileResults res = decomp.decompileFunction(func, 120, monitor);
        if (res == null || !res.decompileCompleted()) {
            throw new IllegalStateException(
                    res == null ? "decompile failed" : String.valueOf(res.getErrorMessage()));
        }
        return res.getDecompiledFunction().getC();
    }

    private void send(OutputStream out, String status, String payload) throws Exception {
        byte[] data = payload.getBytes(StandardCharsets.UTF_8);
        String header = status + " " + data.length + "\n";
        out.write(header.getBytes(StandardCharsets.UTF_8));
        out.write(data);
        out.flush();
    }
}
