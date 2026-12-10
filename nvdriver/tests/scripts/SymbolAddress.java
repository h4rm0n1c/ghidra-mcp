// Test-only, read-only. Prints "address=<addr>" for the first global symbol with the given name.
//@category nvdriver-tests

import ghidra.app.script.GhidraScript;
import ghidra.program.model.symbol.Symbol;

public class SymbolAddress extends GhidraScript {
    @Override
    public void run() throws Exception {
        for (Symbol s : currentProgram.getSymbolTable().getGlobalSymbols(getScriptArgs()[0])) {
            println("address=" + s.getAddress());
            return;
        }
        println("address=none");
    }
}
