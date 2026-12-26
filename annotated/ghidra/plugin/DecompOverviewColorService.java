package decomp;

import java.awt.*;
import java.util.*;
import java.util.List;

import javax.swing.Timer;

import docking.action.DockingActionIf;
import generic.theme.GThemeDefaults.Colors;
import ghidra.app.plugin.core.overview.*;
import ghidra.framework.plugintool.PluginTool;
import ghidra.framework.plugintool.util.PluginException;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Program;
import ghidra.util.HelpLocation;
import ghidra.util.Msg;

/**
 * The status overview bar, and how the plugin loads itself: the CodeBrowser's
 * OverviewColorPlugin instantiates every OverviewColorService on the class path, so
 * nobody has to tick DecompMatchPlugin in File > Configure.
 */
public class DecompOverviewColorService implements OverviewColorService {
	/** The bars of every window; weak, a closed window's goes with it. */
	private static final Set<OverviewColorComponent> BARS =
		Collections.newSetFromMap(new WeakHashMap<>());

	private Program program;

	/** Draws the bars again, after the status was loaded. */
	static void repaint() {
		BARS.forEach(OverviewColorComponent::refreshAll);
	}

	@Override
	public void initialize(PluginTool tool) {
		// The tool is still restoring its plugins, and adding one then breaks Ghidra's
		// loop over them. A modal dialog, as for opening an archive or a program, runs
		// events from inside such a loop: wait for the window and for no dialog.
		Timer wait = new Timer(100, null);
		wait.addActionListener(event -> {
			if (!tool.isVisible() || Arrays.stream(Window.getWindows())
					.anyMatch(w -> w instanceof Dialog d && d.isModal() && d.isShowing())) {
				return;
			}
			wait.stop();
			if (tool.getManagedPlugins().stream().anyMatch(DecompMatchPlugin.class::isInstance)) {
				return;
			}
			try {
				tool.addPlugin(DecompMatchPlugin.class.getName());
			}
			catch (PluginException e) {
				Msg.showError(this, null, DecompStatus.NAME, "cannot add the plugin", e);
			}
		});
		wait.start();
	}

	@Override
	public String getName() {
		return DecompStatus.NAME + " status";
	}

	private DecompStatus.Run runAt(Address a) {
		DecompStatus s = DecompStatus.current;
		// no address: the listing view is empty
		return s == null || program == null || a == null || !a.isMemoryAddress() ||
			!s.covers(program) ? null
				: s.runAt(a.getOffset());
	}

	@Override
	public Color getColor(Address a) {
		DecompStatus.Run r = runAt(a);
		return r == null || r.status().equals("none") ? Colors.BACKGROUND
				: DecompStatus.colour(r.status());
	}

	@Override
	public String getToolTipText(Address a) {
		DecompStatus.Run r = runAt(a);
		return r == null ? "" : r.status() + ": " + r.kind();
	}

	@Override
	public List<DockingActionIf> getActions() {
		return List.of();
	}

	@Override
	public HelpLocation getHelpLocation() {
		return new HelpLocation(OverviewColorPlugin.HELP_TOPIC, OverviewColorPlugin.HELP_TOPIC);
	}

	@Override
	public void setProgram(Program program) {
		this.program = program;
	}

	@Override
	public Program getProgram() {
		return program;
	}

	@Override
	public void setOverviewComponent(OverviewColorComponent component) {
		BARS.add(component);
	}
}
