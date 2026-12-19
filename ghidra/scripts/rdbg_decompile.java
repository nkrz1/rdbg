//@category rdbg
import java.io.FileWriter;

import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionManager;

public class rdbg_decompile extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        if (args.length < 2) {
            throw new IllegalArgumentException("usage: rdbg_decompile <address> <output_file>");
        }
        String hex = args[0].trim();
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
        DecompInterface decomp = new DecompInterface();
        try {
            decomp.openProgram(currentProgram);
            DecompileResults res = decomp.decompileFunction(func, 120, monitor);
            if (!res.decompileCompleted()) {
                throw new IllegalStateException(res.getErrorMessage());
            }
            String code = res.getDecompiledFunction().getC();
            try (FileWriter writer = new FileWriter(args[1])) {
                writer.write(code);
            }
        } finally {
            decomp.dispose();
        }
    }
}
