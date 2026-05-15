import tkinter as tk
from tkinter import scrolledtext
from tkinter import ttk
from tkinter import messagebox
import sys, traceback, re

class CapeOptionsBuilder:
    MAX_BREAKPOINTS = 4

    def __init__(self, master):
        self.master = master
        master.title("Capemon CAPEyara Options Builder")
        master.geometry("1050x800") # Optimized to fit wide grid rows and current content height

        # Variables for General Options
        self.nop_rdtscp_var = tk.BooleanVar()
        self.clear_var = tk.BooleanVar()
        self.global_count_var = tk.StringVar()
        self.typestring_var = tk.StringVar()
        self.exclude_apis_var = tk.StringVar()
        self.unhook_apis_var = tk.StringVar()
        self.ntdll_protect_var = tk.BooleanVar()
        self.no_logs_var = tk.StringVar()
        self.force_sleepskip_var = tk.BooleanVar()
        self.coverage_modules_var = tk.StringVar()
        self.ntdll_remap_var = tk.BooleanVar()
        self.export_var = tk.StringVar()
        self.break_on_return_var = tk.StringVar()
        self.monitor_var = tk.StringVar()
        self.patch_var = tk.StringVar()
        self.additional_options_var = tk.StringVar()

        self.breakpoints = []

        # Output variable
        self.cape_options_output = tk.StringVar()

        self._create_widgets()
        # Initial update to populate the output field
        # Call after widgets are created to ensure output_text exists
        self._update_cape_options() 
        

    def _create_widgets(self):
        # --- Main Scrollable Container ---
        main_container = ttk.Frame(self.master)
        main_container.pack(fill="both", expand=True)

        self.main_canvas = tk.Canvas(main_container, highlightthickness=0)
        self.main_canvas.pack(side=tk.LEFT, fill="both", expand=True)

        main_scrollbar = ttk.Scrollbar(main_container, orient="vertical", command=self.main_canvas.yview)
        main_scrollbar.pack(side=tk.RIGHT, fill="y")

        self.main_canvas.configure(yscrollcommand=main_scrollbar.set)

        self.main_content = ttk.Frame(self.main_canvas)
        self.main_canvas_window = self.main_canvas.create_window((0, 0), window=self.main_content, anchor="nw")

        self.main_content.bind(
            "<Configure>",
            lambda e: self.main_canvas.configure(scrollregion=self.main_canvas.bbox("all"))
        )
        self.main_canvas.bind(
            "<Configure>",
            lambda e: self.main_canvas.itemconfigure(self.main_canvas_window, width=e.width)
        )

        # --- Debugger Breakpoints Frame (can expand vertically) ---
        self.breakpoints_frame = ttk.LabelFrame(self.main_content, text="Debugger Breakpoints", padding="10") # Removed fill="x"
        self.breakpoints_frame.pack(padx=10, pady=10, fill="both", expand=True) # Allow vertical expansion

        self.breakpoints_canvas = tk.Canvas(self.breakpoints_frame, highlightthickness=0) # Remove default canvas border
        self.breakpoints_canvas.pack(side=tk.LEFT, fill="both", expand=True)

        self.breakpoints_scrollbar = ttk.Scrollbar(self.breakpoints_frame, orient="vertical", command=self.breakpoints_canvas.yview)
        self.breakpoints_scrollbar.pack(side=tk.RIGHT, fill="y")

        self.breakpoints_canvas.configure(yscrollcommand=self.breakpoints_scrollbar.set)

        self.breakpoints_inner_frame = ttk.Frame(self.breakpoints_canvas) # This frame holds all breakpoint rows
        self.breakpoints_canvas_window = self.breakpoints_canvas.create_window((0, 0), window=self.breakpoints_inner_frame, anchor="nw")

        # Bind events to handle scrolling and resizing correctly
        self.breakpoints_inner_frame.bind(
            "<Configure>",
            lambda e: self.breakpoints_canvas.configure(scrollregion=self.breakpoints_canvas.bbox("all"))
        )
        self.breakpoints_canvas.bind(
            "<Configure>",
            lambda e: self.breakpoints_canvas.itemconfigure(self.breakpoints_canvas_window, width=e.width)
        )

        # Moved add_breakpoint_button outside the canvas but inside the frame
        self.add_breakpoint_button = ttk.Button(self.breakpoints_frame, text="Add Breakpoint", command=self._add_breakpoint_row) 
        self.add_breakpoint_button.pack(pady=5)

        # --- Options Frame ---
        unpacker_rdtsc_frame = ttk.LabelFrame(self.main_content, text="Global Options", padding="10")
        unpacker_rdtsc_frame.pack(padx=10, pady=10, fill="x")

        # Single-row options
        ttk.Label(unpacker_rdtsc_frame, text="count").grid(row=0, column=0, sticky="w", padx=(0, 2), pady=2)
        global_count_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.global_count_var, width=12, validate='key', validatecommand=(self.master.register(self._validate_integer_input), '%P'))
        global_count_entry.grid(row=0, column=1, sticky="w", padx=(0, 8), pady=2)
        global_count_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Checkbutton(unpacker_rdtsc_frame, text="clear", variable=self.clear_var, command=self._update_cape_options).grid(row=0, column=2, sticky="w", padx=(0, 8), pady=2)
        ttk.Checkbutton(unpacker_rdtsc_frame, text="ntdll-protect", variable=self.ntdll_protect_var, command=self._update_cape_options).grid(row=0, column=3, sticky="w", padx=(0, 8), pady=2)
        ttk.Checkbutton(unpacker_rdtsc_frame, text="ntdll-remap", variable=self.ntdll_remap_var, command=self._update_cape_options).grid(row=0, column=4, sticky="w", padx=(0, 8), pady=2)
        ttk.Checkbutton(unpacker_rdtsc_frame, text="force-sleepskip", variable=self.force_sleepskip_var, command=self._update_cape_options).grid(row=0, column=5, sticky="w", padx=(0, 8), pady=2)
        ttk.Checkbutton(unpacker_rdtsc_frame, text="nop-rdtscp", variable=self.nop_rdtscp_var, command=self._update_cape_options).grid(row=0, column=6, sticky="w", padx=(0, 8), pady=2)
        ttk.Label(unpacker_rdtsc_frame, text="no-logs:").grid(row=0, column=7, sticky="w", padx=(0, 2), pady=2)
        no_logs_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.no_logs_var, width=2)
        no_logs_entry.grid(row=0, column=8, sticky="w", padx=(0, 8), pady=2)
        no_logs_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="typestring").grid(row=1, column=0, sticky="w", padx=(0, 2), pady=2)
        typestring_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.typestring_var, width=45)
        typestring_entry.grid(row=1, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        typestring_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="exclude-apis").grid(row=2, column=0, sticky="w", padx=(0, 2), pady=2)
        exclude_apis_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.exclude_apis_var, width=45)
        exclude_apis_entry.grid(row=2, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        exclude_apis_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="unhook-apis").grid(row=3, column=0, sticky="w", padx=(0, 2), pady=2)
        unhook_apis_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.unhook_apis_var, width=45)
        unhook_apis_entry.grid(row=3, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        unhook_apis_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="coverage-modules").grid(row=7, column=0, sticky="w", padx=(0, 2), pady=2)
        coverage_modules_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.coverage_modules_var, width=45)
        coverage_modules_entry.grid(row=7, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        coverage_modules_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="export").grid(row=9, column=0, sticky="w", padx=(0, 2), pady=2)
        export_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.export_var, width=45)
        export_entry.grid(row=9, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        export_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="break-on-return").grid(row=10, column=0, sticky="w", padx=(0, 2), pady=2)
        break_on_return_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.break_on_return_var, width=45)
        break_on_return_entry.grid(row=10, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        break_on_return_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="monitor").grid(row=11, column=0, sticky="w", padx=(0, 2), pady=2)
        monitor_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.monitor_var, width=45)
        monitor_entry.grid(row=11, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        monitor_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="patch").grid(row=12, column=0, sticky="w", padx=(0, 2), pady=2)
        patch_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.patch_var, width=45)
        patch_entry.grid(row=12, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        patch_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(unpacker_rdtsc_frame, text="other").grid(row=13, column=0, sticky="w", padx=(0, 2), pady=2)
        additional_entry = ttk.Entry(unpacker_rdtsc_frame, textvariable=self.additional_options_var, width=45)
        additional_entry.grid(row=13, column=1, columnspan=5, sticky="ew", padx=(0, 8), pady=2)
        additional_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        # Keep row-0 checkboxes anchored together; use a far-right spacer for stretch.
        unpacker_rdtsc_frame.columnconfigure(20, weight=1)


        # --- Output Preview Frame ---
        output_frame = ttk.LabelFrame(self.main_content, text="Generated cape_options", padding="10")
        output_frame.pack(padx=10, pady=10, fill="both", expand=True)

        self.output_text = scrolledtext.ScrolledText(output_frame, wrap="word", height=3, state="disabled", font=("Consolas", 10))
        self.output_text.pack(fill="both", expand=True)

        button_row = ttk.Frame(output_frame)
        button_row.pack(fill="x", pady=5)

        copy_button = ttk.Button(button_row, text="Copy to Clipboard", command=self._copy_to_clipboard)
        copy_button.pack(side=tk.LEFT, padx=(0, 6))

        clear_button = ttk.Button(button_row, text="Clear All", command=self._clear_all_fields)
        clear_button.pack(side=tk.RIGHT)
        
        self._add_breakpoint_row() # Add an initial breakpoint row

    def _add_breakpoint_row(self):
        if len(self.breakpoints) >= self.MAX_BREAKPOINTS:
            messagebox.showwarning("Limit Reached", f"Maximum of {self.MAX_BREAKPOINTS} breakpoints allowed.")
            self.add_breakpoint_button.config(state="disabled")
            return

        bp_index = len(self.breakpoints)
        bp_row_frame = ttk.Frame(self.breakpoints_inner_frame, borderwidth=2, relief="groove", padding="5")
        bp_row_frame.pack(fill="x", padx=5, pady=2)

        bp_vars = {
            "bp_index": bp_index,
            "address_var": tk.StringVar(),
            "is_br_var": tk.BooleanVar(),
            "is_sysbp_var": tk.BooleanVar(),
            "type_var": tk.StringVar(value="x"), # Default to execution
            "action_var": tk.StringVar(value=""),
            "action_arg_var": tk.StringVar(),
            "hc_var": tk.StringVar(),
            "sysbpmode_var": tk.StringVar(),
            "frame": bp_row_frame # Store the frame for removal
        }
        self.breakpoints.append(bp_vars)

        # Register validation command for integer inputs
        vcmd = (self.master.register(self._validate_integer_input), '%P')

        row_num = 0
        bp_label = ttk.Label(bp_row_frame, text=f"BP {bp_index}: Address/ID:") # Define bp_label here
        bp_label.grid(row=row_num, column=0, sticky="w", pady=1, padx=(0, 8)) # BP Index and Address/ID
        ttk.Checkbutton(bp_row_frame, text="BR", variable=bp_vars["is_br_var"], command=lambda: self._toggle_bp_kind(bp_vars, "br")).grid(row=row_num, column=5, sticky="w", pady=1)
        ttk.Checkbutton(bp_row_frame, text="SYSBP", variable=bp_vars["is_sysbp_var"], command=lambda: self._toggle_bp_kind(bp_vars, "sysbp")).grid(row=row_num, column=6, sticky="w", pady=1)
        address_entry = ttk.Entry(bp_row_frame, textvariable=bp_vars["address_var"], width=15)
        address_entry.grid(row=row_num, column=1, sticky="ew", pady=1, padx=(0, 8))
        address_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())
        
        # Offset and From End
        bp_vars["offset_var"] = tk.StringVar()
        bp_vars["from_end_var"] = tk.BooleanVar()
        
        ttk.Label(bp_row_frame, text="Offset(+/-):").grid(row=row_num, column=2, sticky="w", pady=1, padx=(0, 8))
        offset_entry = ttk.Entry(bp_row_frame, textvariable=bp_vars["offset_var"], width=5)
        offset_entry.grid(row=row_num, column=3, sticky="w", padx=(0, 8), pady=1)
        bp_vars["offset_var"].trace_add("write", lambda *args: self._update_cape_options())
        
        ttk.Checkbutton(bp_row_frame, text="From End", variable=bp_vars["from_end_var"], command=self._update_cape_options).grid(row=row_num, column=4, sticky="w", pady=1, padx=(0, 8))

        ttk.Label(bp_row_frame, text="Type:").grid(row=row_num, column=7, sticky="w", pady=1, padx=(0, 8))
        bp_vars["bp_label_widget"] = bp_label # Store reference to the label widget
        type_options = ["x", "r", "w", "rw"]
        type_dropdown = ttk.Combobox(bp_row_frame, textvariable=bp_vars["type_var"], values=type_options, state="readonly", width=5)
        type_dropdown.grid(row=row_num, column=8, sticky="ew", pady=1, padx=(0, 8))
        type_dropdown.bind("<<ComboboxSelected>>", lambda _: self._update_cape_options())
        
        row_num += 1 # Increment row_num for the next set of controls
        ttk.Label(bp_row_frame, text="Action:").grid(row=row_num, column=0, sticky="w", pady=1, padx=(0, 8))
        action_options = [
            "", "seteax", "setebx", "setecx", "setedx", "setesi", "setedi", "setptr",
            "setsrc", "setdst", "clearzeroflag", "setzeroflag", "flipzeroflag",
            "clearsignflag", "setsignflag", "flipsignflag", "clearcarryflag",
            "setcarryflag", "flipcarryflag", "jmp", "count", "skip", "nop", "wret",
            "goto", "call", "push", "pop", "ret", "unwind", "stop", "step2oep",
            "sleep", "exit", "hooks", "hook-watch", "setbp0", "setbp1", "setbp2",
            "setbp3", "dumpimage", "dumpimage", "dumpsize", "setdump:", "dump", "dump",
            "dumpstrings", "dumpstack", "guard", "scan", "print", "string", "custom"
        ]
        action_dropdown = ttk.Combobox(bp_row_frame, textvariable=bp_vars["action_var"], values=action_options, state="readonly", width=15)
        action_dropdown.grid(row=row_num, column=1, sticky="ew", pady=1, padx=(0, 8))
        action_dropdown.bind("<<ComboboxSelected>>", lambda _: self._update_cape_options())
        ttk.Entry(bp_row_frame, textvariable=bp_vars["action_arg_var"], width=25).grid(row=row_num, column=2, columnspan=2, sticky="ew", pady=1, padx=(0, 8))

        bp_vars["action_arg_var"].trace_add("write", lambda *args: self._update_cape_options())

        row_num += 1
        ttk.Label(bp_row_frame, text="Hit Count:").grid(row=row_num, column=0, sticky="w", pady=1, padx=(0, 8))
        hc_entry = ttk.Entry(bp_row_frame, textvariable=bp_vars["hc_var"], width=10, validate='key', validatecommand=vcmd)
        hc_entry.grid(row=row_num, column=1, sticky="ew", pady=1, padx=(0, 8))
        hc_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        ttk.Label(bp_row_frame, text="sysbpmode:").grid(row=row_num, column=2, sticky="w", pady=1, padx=(0, 8))
        sysbpmode_entry = ttk.Entry(bp_row_frame, textvariable=bp_vars["sysbpmode_var"], width=2)
        sysbpmode_entry.grid(row=row_num, column=3, sticky="w", pady=1, padx=(0, 8))
        sysbpmode_entry.bind("<KeyRelease>", lambda event: self._update_cape_options())

        remove_button = ttk.Button(bp_row_frame, text="Remove", command=lambda: self._remove_breakpoint_row(bp_vars))
        remove_button.grid(row=row_num, column=9, sticky="e", padx=5)

        bp_row_frame.columnconfigure(1, weight=1)
        bp_row_frame.columnconfigure(3, weight=1) # Still allow offset entry to expand if needed
        # Removed bp_row_frame.columnconfigure(9, weight=1) to prevent excessive stretching

        self.breakpoints_inner_frame.update_idletasks()
        self.breakpoints_canvas.config(scrollregion=self.breakpoints_canvas.bbox("all"))
        # Manage add_breakpoint_button state
        if len(self.breakpoints) >= self.MAX_BREAKPOINTS:
            self.add_breakpoint_button.config(state="disabled")
        else:
            self.add_breakpoint_button.config(state="normal")
        self._update_cape_options()

    def _remove_breakpoint_row(self, bp_vars_to_remove):
        bp_vars_to_remove["frame"].destroy()
        self.breakpoints.remove(bp_vars_to_remove)
        # Re-index remaining breakpoints for correct bpX numbering and update their labels
        for i, bp_vars in enumerate(self.breakpoints):
            bp_vars["bp_index"] = i
            bp_vars["bp_label_widget"].config(text=f"BP {i}: Address/ID:") # Update the label text
        self.breakpoints_inner_frame.update_idletasks()
        self.breakpoints_canvas.config(scrollregion=self.breakpoints_canvas.bbox("all"))
        if len(self.breakpoints) < self.MAX_BREAKPOINTS:
            self.add_breakpoint_button.config(state="normal")
        self._update_cape_options()

    def _toggle_bp_kind(self, bp_vars, selected_kind):
        """Ensure BR and SYSBP are mutually exclusive and refresh output."""
        if selected_kind == "sysbp" and bp_vars["is_sysbp_var"].get():
            bp_vars["is_br_var"].set(False)
        elif selected_kind == "br" and bp_vars["is_br_var"].get():
            bp_vars["is_sysbp_var"].set(False)
        self._update_cape_options()

    def _update_cape_options(self):
        options = []

        if self.nop_rdtscp_var.get():
            options.append("nop-rdtscp=1")

        if self.clear_var.get():
            options.append("clear")

        global_count = self.global_count_var.get().strip()
        if global_count:
            options.append(f"count={global_count}")

        exclude_apis = self.exclude_apis_var.get().strip()
        if exclude_apis:
            sanitized = re.sub(r'[ ,;]+', ':', exclude_apis).strip(':')
            options.append(f"exclude-apis={sanitized}")

        unhook_apis = self.unhook_apis_var.get().strip()
        if unhook_apis:
            sanitized = re.sub(r'[ ,;]+', ':', unhook_apis).strip(':')
            options.append(f"unhook-apis={sanitized}")

        typestring = self.typestring_var.get().strip()
        if typestring:
            options.append(f"typestring={typestring}")
        if self.ntdll_protect_var.get():
            options.append("ntdll-protect=0")
        no_logs = self.no_logs_var.get().strip()
        if no_logs:
            options.append(f"no-logs={no_logs}")
        if self.force_sleepskip_var.get():
            options.append("force-sleepskip=1")
        coverage_modules = self.coverage_modules_var.get().strip()
        if coverage_modules:
            sanitized = re.sub(r'[ ,;]+', ':', coverage_modules).strip(':')
            options.append(f"coverage-modules={sanitized}")
        if self.ntdll_remap_var.get():
            options.append("ntdll-remap=0")
        export_val = self.export_var.get().strip()
        if export_val:
            options.append(f"export={export_val}")
        break_on_return = self.break_on_return_var.get().strip()
        if break_on_return:
            options.append(f"break-on-return={break_on_return}")
        monitor = self.monitor_var.get().strip()
        if monitor:
            options.append(f"monitor={monitor}")
        patch = self.patch_var.get().strip()
        if patch:
            options.append(f"patch={patch}")

        # Debugger Breakpoints
        for bp_vars in self.breakpoints:
            bp_index = bp_vars["bp_index"]
            address = bp_vars["address_var"].get().strip()
            is_br = bp_vars["is_br_var"].get()
            bp_type = bp_vars["type_var"].get().strip()
            action = bp_vars["action_var"].get().strip()
            action_arg = bp_vars["action_arg_var"].get().strip()
            hc_value = bp_vars["hc_var"].get().strip()
            sysbpmode_value = bp_vars["sysbpmode_var"].get().strip()

            if address:
                offset = bp_vars["offset_var"].get().strip()
                from_end = bp_vars["from_end_var"].get()
                if bp_vars["is_sysbp_var"].get():
                    bp_string = f"sysbp={address}"
                else:
                    bp_key = "br" if is_br else "bp"
                    bp_string = f"{bp_key}{bp_index}={address}"
                if from_end:
                    bp_string += "*"
                
                if offset: # Only process if offset is not empty
                    try:
                        offset_int = int(offset)
                        if offset_int > 0:
                            bp_string += f"+{offset_int}"
                        elif offset_int < 0:
                            bp_string += str(offset_int) # int() already includes the '-' for negative numbers
                    except ValueError: # If not a valid integer, do not append anything
                        pass
                options.append(bp_string)
            
            if bp_type and bp_type != "x": # 'x' is default, so only add if different
                options.append(f"type{bp_index}={bp_type}")
            
            if action:
                if action_arg:
                    options.append(f"action{bp_index}={action}:{action_arg}")
                else:
                    options.append(f"action{bp_index}={action}")

            if hc_value and hc_value.isdigit():
                options.append(f"hc{bp_index}={hc_value}")
            if sysbpmode_value:
                options.append(f"sysbpmode={sysbpmode_value}")

        additional_options = self.additional_options_var.get().strip()
        if additional_options:
            options.extend([token.strip() for token in additional_options.split(",") if token.strip()])

        generated_string = ",".join(options)
        self.cape_options_output.set(generated_string)

        # Update the Text widget
        self.output_text.config(state="normal")
        self.output_text.delete(1.0, tk.END)
        self.output_text.insert(tk.END, generated_string)
        self.output_text.config(state="disabled")

    def _copy_to_clipboard(self):
        self.master.clipboard_clear()
        self.master.clipboard_append(self.cape_options_output.get())
        messagebox.showinfo("Copied", "cape_options string copied to clipboard!")

    @staticmethod
    def _validate_integer_input(new_value):
        """Allow only empty input or digits for integer-only entry fields."""
        return new_value == "" or new_value.isdigit()

    def _clear_all_fields(self):
        """Resets all input fields to their default or empty states."""
        # General Options
        self.nop_rdtscp_var.set(False)
        self.clear_var.set(False)
        self.global_count_var.set("")
        self.typestring_var.set("")
        self.exclude_apis_var.set("")
        self.unhook_apis_var.set("")
        self.ntdll_protect_var.set(False)
        self.no_logs_var.set("")
        self.force_sleepskip_var.set(False)
        self.coverage_modules_var.set("")
        self.ntdll_remap_var.set(False)
        self.export_var.set("")
        self.break_on_return_var.set("")
        self.monitor_var.set("")
        self.patch_var.set("")
        self.additional_options_var.set("")

        # Breakpoints
        # Destroy all existing breakpoint frames
        for bp_vars in self.breakpoints:
            bp_vars["frame"].destroy()
        self.breakpoints.clear() # Clear the list of breakpoint configurations
        self._add_breakpoint_row() # Add one fresh breakpoint row

        self._update_cape_options()
        messagebox.showinfo("Cleared", "All input fields have been reset.")

    @staticmethod
    # Changed to staticmethod to allow calling it even if 'app' instance fails to initialize
    def _show_error_details(master_widget, error_message, traceback_details):
        """Displays error details in a new Toplevel window for easy copying."""
        error_window = tk.Toplevel(master_widget)
        error_window.title("Application Error Details")
        error_window.geometry("700x500")

        # Make the error window modal
        error_window.grab_set()
        error_window.transient(master_widget)

        error_text_widget = scrolledtext.ScrolledText(error_window, wrap="word", height=20, width=80, font=("Consolas", 10))
        error_text_widget.pack(padx=10, pady=10, fill="both", expand=True)
        
        full_error_content = f"An unexpected error occurred: {error_message}\n\n" \
                             f"Python Version: {sys.version}\n" \
                             f"Error Type: {type(error_message).__name__}\n\n" \
                             f"Traceback:\n{traceback_details}"

        error_text_widget.insert(tk.END, full_error_content)
        error_text_widget.config(state="disabled") # Make it read-only but selectable

        copy_button = ttk.Button(error_window, text="Copy All to Clipboard",
                                 command=lambda: CapeOptionsBuilder._copy_error_to_clipboard(error_window, error_text_widget, error_window))
        copy_button.pack(pady=5)

    @staticmethod
    def _copy_error_to_clipboard(master, text_widget, parent_window):
        master.clipboard_clear()
        master.clipboard_append(text_widget.get(1.0, tk.END))
        messagebox.showinfo("Copied", "Error details copied to clipboard!", parent=parent_window)

if __name__ == "__main__":
    try:
        root = tk.Tk()
        app = CapeOptionsBuilder(root)
        root.mainloop()
    except Exception as e:
        error_detail = traceback.format_exc()
        CapeOptionsBuilder._show_error_details(root, e, error_detail)
