// Test-only script (disposable fixture projects only). Prints the plate comment at the
// function named by the first argument, then sets it to "test-marker". Used to check that
// run_script read_only=true rolls the change back.
//@category nvdriver-tests

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.CodeUnit;
import ghidra.program.model.listing.Function;

public class WriteMarker extends GhidraScript {
    @Override
    public void run() throws Exception {
        String name = getScriptArgs().length > 0 ? getScriptArgs()[0] : "impl_a";
        Function fn = getGlobalFunctions(name).get(0);
        CodeUnit cu = currentProgram.getListing().getCodeUnitAt(fn.getEntryPoint());
        println("before=" + cu.getComment(CodeUnit.PLATE_COMMENT));
        cu.setComment(CodeUnit.PLATE_COMMENT, "test-marker");
        println("set");
    }
}
