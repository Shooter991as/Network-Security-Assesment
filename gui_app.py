#!/usr/bin/env python3
"""
Advanced Security Scanner - Graphical User Interface
Professional GUI application for network security scanning.
"""

import tkinter as tk
from tkinter import ttk, scrolledtext, messagebox, filedialog
import threading
import queue
import os
import sys
import logging
from pathlib import Path
from typing import Optional, List
import webbrowser

# Add project root to path
sys.path.insert(0, str(Path(__file__).parent))

from scanner.nmap_runner import NmapRunner
from scanner.scan_profile import ScanProfile
from analyzer.parser import NmapParser
from analyzer.risk_engine import RiskEngine
from reports.report_generator import ReportGenerator


# Configure logging
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)


class ModernScrollText(scrolledtext.ScrolledText):
    """Modern styled scrollable text widget."""
    
    def __init__(self, parent, **kwargs):
        kwargs.setdefault('font', ('Consolas', 10))
        kwargs.setdefault('bg', '#1e1e1e')
        kwargs.setdefault('fg', '#d4d4d4')
        kwargs.setdefault('insertbackground', '#ffffff')
        kwargs.setdefault('selectbackground', '#264f78')
        kwargs.setdefault('wrap', tk.WORD)
        super().__init__(parent, **kwargs)


class SecurityScannerGUI:
    """Professional GUI application for security scanning."""
    
    def __init__(self, root):
        self.root = root
        self.root.title("Advanced Security Scanner")
        self.root.geometry("1300x850")
        self.root.minsize(1100, 700)
        
        # Variables
        self.target_var = tk.StringVar()
        self.profile_var = tk.StringVar(value="quick")
        self.custom_args_var = tk.StringVar()
        self.timeout_var = tk.IntVar(value=300)
        self.sudo_var = tk.BooleanVar(value=False)
        self.cve_db_var = tk.StringVar(value="reports/cve_mapping.csv")
        self.output_dir_var = tk.StringVar(value="reports")
        
        # Scanner components
        self.scanner = None
        self.scan_thread = None
        self.is_scanning = False
        self.message_queue = queue.Queue()
        
        # Current scan results
        self.current_results = None
        self.current_reports = None
        
        # Setup UI - MUST call _setup_styles FIRST to initialize colors
        self._setup_styles()
        
        # Now we can set background color after colors are initialized
        self.root.configure(bg=self.colors['bg_main'])
        
        self._create_widgets()
        self._process_queue()
        
    def _setup_styles(self):
        """Configure ultra-modern professional theme system."""
        style = ttk.Style()
        style.theme_use('clam')
        
        # Premium professional color palette - Enterprise Blue Theme
        self.colors = {
            # Backgrounds
            'bg_main': '#0f172a',  # Dark slate
            'bg_header': 'linear-gradient(135deg, #1e3a8a 0%, #3b82f6 50%, #60a5fa 100%)',
            'bg_header_solid': '#1e3a8a',
            'bg_card': '#ffffff',
            'bg_card_dark': '#1e293b',
            'bg_card_alt': '#f8fafc',
            'bg_card_hover': '#f1f5f9',
            
            # Primary colors - Professional Blue
            'primary': '#3b82f6',
            'primary_dark': '#2563eb',
            'primary_light': '#60a5fa',
            'primary_hover': '#2563eb',
            'primary_gradient': '#1e40af',
            
            # Accent colors
            'success': '#10b981',
            'success_dark': '#059669',
            'danger': '#ef4444',
            'danger_dark': '#dc2626',
            'warning': '#f59e0b',
            'info': '#06b6d4',
            
            # Text colors
            'text_primary': '#0f172a',
            'text_secondary': '#475569',
            'text_light': '#94a3b8',
            'text_white': '#ffffff',
            'text_muted': '#64748b',
            
            # Borders and dividers
            'border': '#e2e8f0',
            'border_dark': '#cbd5e1',
            'border_light': '#f1f5f9',
            'divider': '#e2e8f0',
            
            # Shadows and effects
            'shadow_sm': '#00000010',
            'shadow_md': '#00000020',
            'shadow_lg': '#00000030',
        }
        
        # ===== TYPOGRAPHY =====
        style.configure('Title.TLabel', 
                       font=('Segoe UI', 24, 'bold'), 
                       background=self.colors['bg_header_solid'],
                       foreground='#ffffff',
                       padding=(0, 0))
        
        style.configure('Subtitle.TLabel',
                       font=('Segoe UI', 11),
                       background=self.colors['bg_header_solid'],
                       foreground='#bfdbfe',
                       padding=(0, 0))
        
        style.configure('Heading.TLabel', 
                       font=('Segoe UI', 12, 'bold'), 
                       background=self.colors['bg_card'],
                       foreground=self.colors['text_primary'],
                       padding=(0, 5))
        
        style.configure('Body.TLabel',
                       font=('Segoe UI', 10),
                       background=self.colors['bg_card'],
                       foreground=self.colors['text_secondary'])
        
        # ===== BUTTONS - Premium Styling =====
        # Primary Button - Large, bold, prominent
        style.configure('Primary.TButton',
                       font=('Segoe UI', 11, 'bold'),
                       background=self.colors['primary'],
                       foreground='#ffffff',
                       borderwidth=0,
                       focuscolor='none',
                       padding=(25, 14),
                       cursor='hand2')
        
        style.map('Primary.TButton',
                 background=[('active', self.colors['primary_dark']),
                            ('pressed', self.colors['primary_gradient'])],
                 relief=[('pressed', 'sunken')])
        
        # Success Button
        style.configure('Success.TButton',
                       font=('Segoe UI', 10, 'bold'),
                       background=self.colors['success'],
                       foreground='#ffffff',
                       borderwidth=0,
                       focuscolor='none',
                       padding=(20, 11),
                       cursor='hand2')
        
        style.map('Success.TButton',
                 background=[('active', self.colors['success_dark']),
                            ('pressed', '#047857')])
        
        # Danger Button
        style.configure('Danger.TButton',
                       font=('Segoe UI', 10, 'bold'),
                       background=self.colors['danger'],
                       foreground='#ffffff',
                       borderwidth=0,
                       focuscolor='none',
                       padding=(20, 11),
                       cursor='hand2')
        
        style.map('Danger.TButton',
                 background=[('active', self.colors['danger_dark']),
                            ('pressed', '#b91c1c')])
        
        # Secondary Button
        style.configure('Secondary.TButton',
                       font=('Segoe UI', 10),
                       background='#64748b',
                       foreground='#ffffff',
                       borderwidth=0,
                       focuscolor='none',
                       padding=(18, 10),
                       cursor='hand2')
        
        style.map('Secondary.TButton',
                 background=[('active', '#475569'),
                            ('pressed', '#334155')])
        
        # ===== NOTEBOOK/TABS - Professional Tab Design =====
        style.configure('TNotebook',
                       background=self.colors['bg_card'],
                       borderwidth=0,
                       tabmargins=[2, 5, 0, 0])
        
        style.configure('TNotebook.Tab',
                       font=('Segoe UI', 11, 'bold'),
                       padding=(25, 14),
                       background='#f1f5f9',
                       foreground=self.colors['text_secondary'],
                       borderwidth=0)
        
        style.map('TNotebook.Tab',
                 background=[('selected', self.colors['bg_card']),
                            ('active', '#e2e8f0')],
                 foreground=[('selected', self.colors['primary_dark']),
                            ('active', self.colors['text_primary'])],
                 expand=[('selected', [1, 1, 1, 0])],
                 borderwidth=[('selected', [0, 0, 0, 0])])
        
        # ===== LABELFRAME - Card Style =====
        style.configure('TLabelframe',
                       background=self.colors['bg_card'],
                       borderwidth=2,
                       relief='flat',
                       bordercolor=self.colors['border_light'])
        
        style.configure('TLabelframe.Label',
                       font=('Segoe UI', 11, 'bold'),
                       background=self.colors['bg_card'],
                       foreground=self.colors['primary_dark'],
                       padding=(0, 0, 10, 0))
        
        # ===== FRAMES =====
        style.configure('Card.TFrame',
                       background=self.colors['bg_card'],
                       relief='flat',
                       borderwidth=0)
        
        style.configure('Elevated.TFrame',
                       background=self.colors['bg_card'],
                       relief='flat',
                       borderwidth=0)
        
        # ===== INPUT FIELDS - Modern Styling =====
        style.configure('TEntry',
                       fieldbackground='#ffffff',
                       borderwidth=2,
                       relief='flat',
                       bordercolor=self.colors['border'],
                       padding=10,
                       insertwidth=2)
        
        style.map('TEntry',
                 bordercolor=[('focus', self.colors['primary']),
                             ('!focus', self.colors['border'])],
                 lightcolor=[('focus', self.colors['primary'])],
                 darkcolor=[('focus', self.colors['primary'])])
        
        # Combobox - Matching Entry Style
        style.configure('TCombobox',
                       fieldbackground='#ffffff',
                       borderwidth=2,
                       relief='flat',
                       bordercolor=self.colors['border'],
                       padding=10,
                       arrowcolor=self.colors['text_secondary'])
        
        style.map('TCombobox',
                 bordercolor=[('focus', self.colors['primary']),
                             ('!focus', self.colors['border'])],
                 arrowcolor=[('active', self.colors['primary'])],
                 lightcolor=[('focus', self.colors['primary'])],
                 darkcolor=[('focus', self.colors['primary'])])
        
        # Spinbox
        style.configure('TSpinbox',
                       fieldbackground='#ffffff',
                       borderwidth=2,
                       relief='flat',
                       bordercolor=self.colors['border'],
                       padding=10,
                       arrowcolor=self.colors['text_secondary'])
        
        style.map('TSpinbox',
                 bordercolor=[('focus', self.colors['primary'])],
                 arrowcolor=[('active', self.colors['primary'])])
        
        # Checkbutton
        style.configure('TCheckbutton',
                       font=('Segoe UI', 10),
                       background=self.colors['bg_card'],
                       foreground=self.colors['text_primary'],
                       focuscolor='none')
        
        style.map('TCheckbutton',
                 indicatorcolor=[('selected', self.colors['primary']),
                                ('!selected', '#ffffff')],
                 background=[('selected', self.colors['bg_card']),
                           ('!selected', self.colors['bg_card'])],
                 bordercolor=[('selected', self.colors['primary']),
                             ('!selected', self.colors['border'])],
                 indicatorrelief=[('selected', 'flat'),
                                ('!selected', 'flat')])
        
        # Scrollbar - Modern styling
        style.configure('TScrollbar',
                       background=self.colors['border_light'],
                       troughcolor=self.colors['bg_card_alt'],
                       borderwidth=0,
                       arrowcolor=self.colors['text_secondary'],
                       width=12)
        
        style.map('TScrollbar',
                 background=[('active', self.colors['border_dark']),
                           ('pressed', self.colors['text_secondary'])],
                 arrowcolor=[('active', self.colors['primary'])])
        
        # Treeview - Professional table styling
        style.configure('Treeview',
                       font=('Segoe UI', 10),
                       background='#ffffff',
                       foreground=self.colors['text_primary'],
                       fieldbackground='#ffffff',
                       rowheight=28,
                       borderwidth=0)
        
        style.configure('Treeview.Heading',
                       font=('Segoe UI', 10, 'bold'),
                       background=self.colors['bg_card_alt'],
                       foreground=self.colors['text_primary'],
                       borderwidth=1,
                       relief='flat')
        
        style.map('Treeview',
                 background=[('selected', self.colors['primary'])],
                 foreground=[('selected', '#ffffff')])
        
        style.map('Treeview.Heading',
                 background=[('active', self.colors['border'])],
                 relief=[('pressed', 'flat')])
        
    def _create_widgets(self):
        """Create and arrange all widgets with professional layout."""
        # Main container with gradient background
        main_frame = tk.Frame(self.root, bg=self.colors['bg_main'])
        main_frame.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)
        
        # Header with gradient effect
        self._create_header(main_frame)
        
        # Content area with professional spacing
        content_frame = tk.Frame(main_frame, bg=self.colors['bg_main'])
        content_frame.pack(fill=tk.BOTH, expand=True, padx=20, pady=(0, 20))
        
        # Elevated card container for notebook (shadow effect simulation)
        shadow_frame = tk.Frame(content_frame, bg=self.colors['bg_main'])
        shadow_frame.pack(fill=tk.BOTH, expand=True, padx=2, pady=2)
        
        # Notebook container with white card background
        card_frame = tk.Frame(shadow_frame, 
                             bg=self.colors['bg_card'], 
                             relief='flat',
                             highlightthickness=0)
        card_frame.pack(fill=tk.BOTH, expand=True)
        
        self.notebook = ttk.Notebook(card_frame, padding="0")
        self.notebook.pack(fill=tk.BOTH, expand=True, padx=0, pady=0)
        
        # Create tabs
        self._create_scan_tab()
        self._create_output_tab()
        self._create_results_tab()
        self._create_reports_tab()
        
        # Status bar
        self._create_status_bar(main_frame)
        
    def _create_header(self, parent):
        """Create premium professional header with gradient effect."""
        # Outer frame for shadow/padding effect
        header_outer = tk.Frame(parent, bg=self.colors['bg_main'])
        header_outer.pack(fill=tk.X, padx=20, pady=(20, 20))
        
        # Main header frame with professional blue gradient background
        header_frame = tk.Frame(header_outer, bg=self.colors['bg_header_solid'], height=140)
        header_frame.pack(fill=tk.X)
        header_frame.pack_propagate(False)
        
        # Gradient overlay effect (using multiple frames for gradient simulation)
        gradient_overlay = tk.Frame(header_frame, bg=self.colors['bg_header_solid'])
        gradient_overlay.pack(fill=tk.BOTH, expand=True)
        
        # Inner content container
        header_inner = tk.Frame(gradient_overlay, bg=self.colors['bg_header_solid'])
        header_inner.pack(fill=tk.BOTH, expand=True, padx=35, pady=30)
        
        # Title section
        title_frame = tk.Frame(header_inner, bg=self.colors['bg_header_solid'])
        title_frame.pack(anchor=tk.W, fill=tk.X)
        
        # Main title with icon
        title_label = ttk.Label(
            title_frame,
            text="🛡️ Advanced Security Scanner",
            style='Title.TLabel'
        )
        title_label.pack(anchor=tk.W)
        
        # Subtitle
        subtitle_label = ttk.Label(
            title_frame,
            text="Enterprise-Grade Network Security Assessment & Vulnerability Analysis Platform",
            style='Subtitle.TLabel'
        )
        subtitle_label.pack(anchor=tk.W, pady=(8, 0))
        
        # Accent line
        accent_line = tk.Frame(header_inner, bg='#60a5fa', height=3)
        accent_line.pack(fill=tk.X, anchor=tk.W, pady=(15, 0))
        
    def _create_scan_tab(self):
        """Create premium scan configuration tab."""
        scan_frame = ttk.Frame(self.notebook, padding="40")
        self.notebook.add(scan_frame, text="  ⚙️  Configuration  ")
        scan_frame.configure(style='Card.TFrame')
        scan_frame.columnconfigure(1, weight=1)
        
        # Section header
        section_header = ttk.Label(
            scan_frame,
            text="Scan Configuration",
            font=('Segoe UI', 16, 'bold'),
            foreground=self.colors['primary_dark'],
            background=self.colors['bg_card']
        )
        section_header.grid(row=0, column=0, columnspan=2, sticky=tk.W, pady=(0, 25))
        
        row = 0
        
        # Target input with better styling
        ttk.Label(scan_frame, text="Target Host/IP:", style='Heading.TLabel').grid(
            row=row, column=0, sticky=tk.W, pady=(0, 8), padx=(0, 20)
        )
        target_frame = ttk.Frame(scan_frame)
        target_frame.grid(row=row, column=1, sticky=(tk.W, tk.E), pady=(0, 8))
        target_frame.columnconfigure(0, weight=1)
        
        target_entry = ttk.Entry(target_frame, textvariable=self.target_var, font=('Segoe UI', 11), width=40)
        target_entry.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 12))
        hint_label = tk.Label(target_frame, text="(e.g., 192.168.1.1 or 192.168.1.0/24)", 
                 font=('Segoe UI', 9), foreground=self.colors['text_light'], bg=self.colors['bg_card'])
        hint_label.grid(row=0, column=1, sticky=tk.W)
        row += 1
        
        # Scan Profile
        ttk.Label(scan_frame, text="Scan Profile:", style='Heading.TLabel').grid(
            row=row, column=0, sticky=tk.W, pady=(0, 10), padx=(0, 25)
        )
        profile_combo = ttk.Combobox(
            scan_frame,
            textvariable=self.profile_var,
            values=ScanProfile.list_profiles(),
            state='readonly',
            font=('Segoe UI', 11),
            width=35
        )
        profile_combo.grid(row=row, column=1, sticky=tk.W, pady=(0, 10))
        profile_combo.bind('<<ComboboxSelected>>', self._on_profile_selected)
        row += 1
        
        # Profile description with info box styling
        desc_container = tk.Frame(scan_frame, bg=self.colors['bg_card_alt'], relief='flat')
        desc_container.grid(row=row, column=1, sticky=(tk.W, tk.E), pady=(0, 20), padx=(0, 0))
        
        self.profile_desc_label = tk.Label(
            desc_container,
            text="",
            font=('Segoe UI', 9),
            foreground=self.colors['text_secondary'],
            wraplength=700,
            background=self.colors['bg_card_alt'],
            justify=tk.LEFT,
            padx=12,
            pady=10
        )
        self.profile_desc_label.pack(anchor=tk.W, fill=tk.X)
        self._update_profile_description()
        row += 1
        
        # Custom Arguments
        ttk.Label(scan_frame, text="Custom Arguments:", style='Heading.TLabel').grid(
            row=row, column=0, sticky=(tk.W, tk.N), pady=(0, 10), padx=(0, 25)
        )
        custom_args_entry = ttk.Entry(
            scan_frame,
            textvariable=self.custom_args_var,
            font=('Consolas', 10),
            width=50
        )
        custom_args_entry.grid(row=row, column=1, sticky=(tk.W, tk.E), pady=(0, 10))
        tk.Label(
            scan_frame,
            text="(Optional: space-separated nmap arguments, overrides profile)",
            font=('Segoe UI', 9),
            foreground=self.colors['text_light'],
            bg=self.colors['bg_card']
        ).grid(row=row+1, column=1, sticky=tk.W, pady=(5, 20))
        row += 2
        
        # Advanced options frame with premium card styling
        advanced_frame = ttk.LabelFrame(scan_frame, text="⚙️ Advanced Options", padding="25")
        advanced_frame.grid(row=row, column=0, columnspan=2, sticky=(tk.W, tk.E), pady=(0, 30))
        advanced_frame.columnconfigure(1, weight=1)
        row += 1
        
        adv_row = 0
        
        # Timeout
        ttk.Label(advanced_frame, text="Timeout (seconds):").grid(
            row=adv_row, column=0, sticky=tk.W, pady=5
        )
        timeout_spin = ttk.Spinbox(
            advanced_frame,
            from_=60,
            to=3600,
            textvariable=self.timeout_var,
            width=10,
            font=('Segoe UI', 10)
        )
        timeout_spin.grid(row=adv_row, column=1, sticky=tk.W, pady=5, padx=(10, 0))
        adv_row += 1
        
        # Sudo
        sudo_check = ttk.Checkbutton(
            advanced_frame,
            text="Use sudo for privileged scans",
            variable=self.sudo_var
        )
        sudo_check.grid(row=adv_row, column=0, columnspan=2, sticky=tk.W, pady=5)
        adv_row += 1
        
        # CVE Database
        ttk.Label(advanced_frame, text="CVE Database:").grid(
            row=adv_row, column=0, sticky=tk.W, pady=5
        )
        cve_frame = ttk.Frame(advanced_frame)
        cve_frame.grid(row=adv_row, column=1, sticky=(tk.W, tk.E), pady=5, padx=(10, 0))
        cve_frame.columnconfigure(0, weight=1)
        
        cve_entry = ttk.Entry(cve_frame, textvariable=self.cve_db_var, font=('Segoe UI', 10))
        cve_entry.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(cve_frame, text="Browse", command=self._browse_cve_db).grid(row=0, column=1)
        adv_row += 1
        
        # Output Directory
        ttk.Label(advanced_frame, text="Output Directory:").grid(
            row=adv_row, column=0, sticky=tk.W, pady=5
        )
        output_frame = ttk.Frame(advanced_frame)
        output_frame.grid(row=adv_row, column=1, sticky=(tk.W, tk.E), pady=5, padx=(10, 0))
        output_frame.columnconfigure(0, weight=1)
        
        output_entry = ttk.Entry(output_frame, textvariable=self.output_dir_var, font=('Segoe UI', 10))
        output_entry.grid(row=0, column=0, sticky=(tk.W, tk.E), padx=(0, 5))
        ttk.Button(output_frame, text="Browse", command=self._browse_output_dir).grid(row=0, column=1)
        
        # Control buttons with premium professional styling
        button_container = tk.Frame(scan_frame, bg=self.colors['bg_card'])
        button_container.grid(row=row, column=0, columnspan=2, pady=(30, 0))
        
        button_frame = tk.Frame(button_container, bg=self.colors['bg_card'])
        button_frame.pack()
        
        self.scan_button = ttk.Button(
            button_frame,
            text="▶  Start Scan",
            command=self._start_scan,
            style='Primary.TButton',
            width=20
        )
        self.scan_button.pack(side=tk.LEFT, padx=(0, 12))
        
        self.stop_button = ttk.Button(
            button_frame,
            text="⏹  Stop Scan",
            command=self._stop_scan,
            state=tk.DISABLED,
            style='Danger.TButton',
            width=20
        )
        self.stop_button.pack(side=tk.LEFT, padx=(0, 12))
        
        self.clear_button = ttk.Button(
            button_frame,
            text="🗑  Clear All",
            command=self._clear_all,
            style='Secondary.TButton',
            width=18
        )
        self.clear_button.pack(side=tk.LEFT, padx=(0, 0))
        
    def _create_output_tab(self):
        """Create output/console tab."""
        output_frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(output_frame, text="  📊 Scan Output  ")
        output_frame.columnconfigure(0, weight=1)
        output_frame.rowconfigure(0, weight=1)
        
        self.output_text = ModernScrollText(output_frame)
        self.output_text.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S), pady=(0, 10))
        
        # Clear output button with better styling
        btn_frame = tk.Frame(output_frame, bg=self.colors['bg_card'])
        btn_frame.grid(row=1, column=0, sticky=tk.E)
        clear_btn = ttk.Button(btn_frame, text="Clear Output", command=self._clear_output, 
                              style='Secondary.TButton', width=15)
        clear_btn.pack()
        
    def _create_results_tab(self):
        """Create results display tab."""
        results_frame = ttk.Frame(self.notebook, padding="15")
        self.notebook.add(results_frame, text="  📈 Results  ")
        results_frame.columnconfigure(0, weight=1)
        results_frame.rowconfigure(1, weight=1)
        
        # Summary frame with better styling
        summary_frame = ttk.LabelFrame(results_frame, text="Summary Statistics", padding="15")
        summary_frame.grid(row=0, column=0, sticky=(tk.W, tk.E), pady=(0, 15))
        summary_frame.columnconfigure(1, weight=1)
        
        self.summary_text = tk.Text(
            summary_frame,
            height=7,
            font=('Segoe UI', 10),
            wrap=tk.WORD,
            bg=self.colors['bg_card_alt'],
            relief=tk.FLAT,
            borderwidth=1,
            highlightthickness=1,
            highlightbackground=self.colors['border'],
            highlightcolor=self.colors['primary'],
            padx=12,
            pady=10
        )
        self.summary_text.grid(row=0, column=0, columnspan=2, sticky=(tk.W, tk.E))
        
        # Results tree with better styling
        results_tree_frame = ttk.LabelFrame(results_frame, text="Detailed Host Results", padding="15")
        results_tree_frame.grid(row=1, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        results_tree_frame.columnconfigure(0, weight=1)
        results_tree_frame.rowconfigure(0, weight=1)
        
        # Treeview with scrollbars
        tree_frame = ttk.Frame(results_tree_frame)
        tree_frame.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        tree_frame.columnconfigure(0, weight=1)
        tree_frame.rowconfigure(0, weight=1)
        
        self.results_tree = ttk.Treeview(
            tree_frame,
            columns=('Host', 'Status', 'Risk Level', 'Risk Score', 'Open Ports', 'Vulnerabilities'),
            show='headings',
            height=15
        )
        
        # Configure columns
        self.results_tree.heading('Host', text='Host IP')
        self.results_tree.heading('Status', text='Status')
        self.results_tree.heading('Risk Level', text='Risk Level')
        self.results_tree.heading('Risk Score', text='Risk Score')
        self.results_tree.heading('Open Ports', text='Open Ports')
        self.results_tree.heading('Vulnerabilities', text='Vulnerabilities')
        
        self.results_tree.column('Host', width=150)
        self.results_tree.column('Status', width=80)
        self.results_tree.column('Risk Level', width=100)
        self.results_tree.column('Risk Score', width=100)
        self.results_tree.column('Open Ports', width=100)
        self.results_tree.column('Vulnerabilities', width=120)
        
        # Scrollbars
        v_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.VERTICAL, command=self.results_tree.yview)
        h_scrollbar = ttk.Scrollbar(tree_frame, orient=tk.HORIZONTAL, command=self.results_tree.xview)
        self.results_tree.configure(yscrollcommand=v_scrollbar.set, xscrollcommand=h_scrollbar.set)
        
        self.results_tree.grid(row=0, column=0, sticky=(tk.W, tk.E, tk.N, tk.S))
        v_scrollbar.grid(row=0, column=1, sticky=(tk.N, tk.S))
        h_scrollbar.grid(row=1, column=0, sticky=(tk.W, tk.E))
        
        # Bind double-click to show details
        self.results_tree.bind('<Double-1>', self._show_host_details)
        
    def _create_reports_tab(self):
        """Create reports management tab."""
        reports_frame = ttk.Frame(self.notebook, padding="25")
        self.notebook.add(reports_frame, text="  📄 Reports  ")
        reports_frame.columnconfigure(0, weight=1)
        
        # Report info with better styling
        info_label = ttk.Label(
            reports_frame,
            text="Generated Reports",
            style='Heading.TLabel',
            font=('Segoe UI', 14, 'bold')
        )
        info_label.grid(row=0, column=0, sticky=tk.W, pady=(0, 20))
        
        # Report buttons frame with better layout
        button_frame = tk.Frame(reports_frame, bg=self.colors['bg_card'])
        button_frame.grid(row=1, column=0, sticky=(tk.W, tk.E), pady=(0, 20))
        
        self.html_btn = ttk.Button(
            button_frame,
            text="📊 Open HTML Report",
            command=self._open_html_report,
            state=tk.DISABLED,
            style='Success.TButton',
            width=22
        )
        self.html_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        self.json_btn = ttk.Button(
            button_frame,
            text="📋 Open JSON Report",
            command=self._open_json_report,
            state=tk.DISABLED,
            style='Success.TButton',
            width=22
        )
        self.json_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        self.csv_btn = ttk.Button(
            button_frame,
            text="📈 Open CSV Report",
            command=self._open_csv_report,
            state=tk.DISABLED,
            style='Success.TButton',
            width=22
        )
        self.csv_btn.pack(side=tk.LEFT, padx=(0, 10))
        
        # Report directory button
        ttk.Button(
            button_frame,
            text="📁 Open Reports Folder",
            command=self._open_reports_folder,
            style='Secondary.TButton',
            width=22
        ).pack(side=tk.LEFT, padx=(0, 0))
        
        # Report info text with better styling
        info_frame = ttk.LabelFrame(reports_frame, text="Report Information", padding="15")
        info_frame.grid(row=2, column=0, sticky=(tk.W, tk.E), pady=(0, 0))
        info_frame.columnconfigure(0, weight=1)
        
        self.report_info_text = tk.Text(
            info_frame,
            height=10,
            font=('Consolas', 10),
            wrap=tk.WORD,
            bg=self.colors['bg_card_alt'],
            relief=tk.FLAT,
            borderwidth=1,
            highlightthickness=1,
            highlightbackground=self.colors['border'],
            padx=12,
            pady=10
        )
        self.report_info_text.grid(row=0, column=0, sticky=(tk.W, tk.E))
        
    def _create_status_bar(self, parent):
        """Create premium professional status bar."""
        # Status bar container with shadow effect
        status_outer = tk.Frame(parent, bg=self.colors['bg_main'])
        status_outer.pack(fill=tk.X, side=tk.BOTTOM, padx=20, pady=(0, 20))
        
        # Main status bar frame
        status_frame = tk.Frame(status_outer, 
                               bg=self.colors['bg_card'], 
                               relief='flat', 
                               borderwidth=0,
                               highlightthickness=2,
                               highlightbackground=self.colors['border_light'])
        status_frame.pack(fill=tk.X)
        
        status_inner = tk.Frame(status_frame, bg=self.colors['bg_card'])
        status_inner.pack(fill=tk.X, padx=20, pady=12)
        status_inner.columnconfigure(1, weight=1)
        
        # Status indicator with colored dot (store reference for updates)
        self.status_dot = tk.Frame(status_inner, bg=self.colors['success'], width=10, height=10)
        self.status_dot.grid(row=0, column=0, sticky=tk.W, padx=(0, 10))
        self.status_dot.pack_propagate(False)
        
        self.status_label = tk.Label(
            status_inner,
            text="Ready",
            font=('Segoe UI', 10, 'bold'),
            foreground=self.colors['text_primary'],
            bg=self.colors['bg_card']
        )
        self.status_label.grid(row=0, column=0, sticky=tk.W, padx=(25, 0))
        
        # Progress indicator
        self.progress_var = tk.StringVar(value="")
        progress_label = tk.Label(
            status_inner,
            textvariable=self.progress_var,
            font=('Segoe UI', 9),
            foreground=self.colors['text_secondary'],
            bg=self.colors['bg_card']
        )
        progress_label.grid(row=0, column=1, sticky=tk.E)
        
    def _on_profile_selected(self, event=None):
        """Update profile description when profile is selected."""
        self._update_profile_description()
        
    def _update_profile_description(self):
        """Update profile description label."""
        profile = self.profile_var.get()
        args = ScanProfile.get_profile(profile)
        if args:
            desc = f"Profile: {profile} - Arguments: {' '.join(args)}"
            self.profile_desc_label.config(text=desc)
        
    def _browse_cve_db(self):
        """Browse for CVE database file."""
        filename = filedialog.askopenfilename(
            title="Select CVE Database File",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")]
        )
        if filename:
            self.cve_db_var.set(filename)
            
    def _browse_output_dir(self):
        """Browse for output directory."""
        directory = filedialog.askdirectory(title="Select Output Directory")
        if directory:
            self.output_dir_var.set(directory)
            
    def _log_output(self, message, level='info'):
        """Log message to output text widget."""
        self.message_queue.put(('output', message, level))
        
    def _update_status(self, message):
        """Update status bar."""
        self.message_queue.put(('status', message))
        
    def _update_progress(self, message):
        """Update progress indicator."""
        self.message_queue.put(('progress', message))
        
    def _process_queue(self):
        """Process messages from queue."""
        try:
            while True:
                msg_type, *args = self.message_queue.get_nowait()
                
                if msg_type == 'output':
                    message, level = args
                    self.output_text.insert(tk.END, f"{message}\n")
                    self.output_text.see(tk.END)
                    
                    # Color coding based on level
                    if level == 'error':
                        self.output_text.tag_add('error', f"end-{len(message)+1}l", "end-1l")
                        self.output_text.tag_config('error', foreground='#ff4444')
                    elif level == 'warning':
                        self.output_text.tag_add('warning', f"end-{len(message)+1}l", "end-1l")
                        self.output_text.tag_config('warning', foreground='#ffaa00')
                    elif level == 'success':
                        self.output_text.tag_add('success', f"end-{len(message)+1}l", "end-1l")
                        self.output_text.tag_config('success', foreground='#44ff44')
                        
                elif msg_type == 'status':
                    status_text = args[0]
                    # Update status with colored indicator dot
                    if "Ready" in status_text or "completed" in status_text.lower():
                        self.status_label.config(text=status_text, foreground=self.colors['success'])
                        self.status_dot.config(bg=self.colors['success'])
                    elif "error" in status_text.lower() or "failed" in status_text.lower():
                        self.status_label.config(text=status_text, foreground=self.colors['danger'])
                        self.status_dot.config(bg=self.colors['danger'])
                    elif "scanning" in status_text.lower() or "initializing" in status_text.lower():
                        self.status_label.config(text=status_text, foreground=self.colors['primary'])
                        self.status_dot.config(bg=self.colors['primary'])
                    else:
                        self.status_label.config(text=status_text, foreground=self.colors['text_secondary'])
                        self.status_dot.config(bg=self.colors['text_secondary'])
                    
                elif msg_type == 'progress':
                    self.progress_var.set(args[0])
                    
        except queue.Empty:
            pass
            
        self.root.after(100, self._process_queue)
        
    def _clear_output(self):
        """Clear output text."""
        self.output_text.delete(1.0, tk.END)
        
    def _clear_all(self):
        """Clear all data."""
        if messagebox.askyesno("Clear All", "Clear all scan data and results?"):
            self._clear_output()
            self.current_results = None
            self.current_reports = None
            for item in self.results_tree.get_children():
                self.results_tree.delete(item)
            self.summary_text.delete(1.0, tk.END)
            self.report_info_text.delete(1.0, tk.END)
            self.html_btn.config(state=tk.DISABLED)
            self.json_btn.config(state=tk.DISABLED)
            self.csv_btn.config(state=tk.DISABLED)
            
    def _validate_input(self):
        """Validate scan input."""
        target = self.target_var.get().strip()
        if not target:
            messagebox.showerror("Error", "Please enter a target to scan.")
            return False
        return True
        
    def _start_scan(self):
        """Start scan in separate thread."""
        if not self._validate_input():
            return
            
        if self.is_scanning:
            messagebox.showwarning("Warning", "Scan is already in progress.")
            return
            
        self.is_scanning = True
        self.scan_button.config(state=tk.DISABLED)
        self.stop_button.config(state=tk.NORMAL)
        
        # Clear previous results
        for item in self.results_tree.get_children():
            self.results_tree.delete(item)
        self.summary_text.delete(1.0, tk.END)
        
        self._log_output("=" * 60, 'info')
        self._log_output("Starting scan...", 'info')
        self._update_status("Initializing scan...")
        
        # Start scan thread
        self.scan_thread = threading.Thread(target=self._run_scan, daemon=True)
        self.scan_thread.start()
        
    def _stop_scan(self):
        """Stop current scan."""
        if self.is_scanning:
            self.is_scanning = False
            self._log_output("Scan cancellation requested...", 'warning')
            self._update_status("Stopping scan...")
            # Note: Actual cancellation would require more complex implementation
            
    def _run_scan(self):
        """Run scan in background thread."""
        try:
            target = self.target_var.get().strip()
            profile = self.profile_var.get()
            custom_args = self.custom_args_var.get().strip()
            timeout = self.timeout_var.get()
            sudo = self.sudo_var.get()
            cve_db = self.cve_db_var.get() if Path(self.cve_db_var.get()).exists() else None
            output_dir = self.output_dir_var.get()
            
            # Initialize scanner
            self._update_progress("Initializing scanner...")
            self._log_output(f"Target: {target}", 'info')
            self._log_output(f"Profile: {profile}", 'info')
            
            # Import SecurityScanner from main
            from main import SecurityScanner
            scanner = SecurityScanner(
                cve_db_path=cve_db,
                output_dir=output_dir,
                timeout=timeout,
                sudo=sudo
            )
            
            # Determine scan arguments
            if custom_args:
                scan_args = custom_args.split()
                self._log_output(f"Using custom arguments: {' '.join(scan_args)}", 'info')
            else:
                scan_args = ScanProfile.get_profile(profile)
                if not scan_args:
                    self._log_output(f"Unknown profile: {profile}", 'error')
                    return
            
            # Run scan
            self._update_progress("Executing scan...")
            self._update_status(f"Scanning {target}...")
            self._log_output(f"Executing: nmap {' '.join([target] + scan_args)}", 'info')
            
            result = scanner.scan_and_assess(
                target=target,
                profile_name=None,
                custom_args=scan_args
            )
            
            if result and "error" not in result:
                self.current_results = result
                
                # Generate reports
                self._update_progress("Generating reports...")
                self._update_status("Generating reports...")
                
                base_name = f"scan_{target.replace('/', '_').replace('.', '_')}"
                reports = scanner.generate_reports(
                    result["scan_data"],
                    result["risk_assessments"],
                    base_name
                )
                self.current_reports = reports
                
                # Update UI
                self.root.after(0, self._display_results, result)
                self.root.after(0, self._display_reports, reports)
                
                self._log_output("Scan completed successfully!", 'success')
                self._update_status("Scan completed")
                self._update_progress("")
                
            else:
                error_msg = result.get("error", "Unknown error") if result else "Scan failed"
                self._log_output(f"Scan failed: {error_msg}", 'error')
                self._update_status("Scan failed")
                self._update_progress("")
                
        except Exception as e:
            self._log_output(f"Error: {str(e)}", 'error')
            self._update_status("Error occurred")
            self._update_progress("")
            logger.exception("Scan error")
            
        finally:
            self.is_scanning = False
            self.root.after(0, lambda: self.scan_button.config(state=tk.NORMAL))
            self.root.after(0, lambda: self.stop_button.config(state=tk.DISABLED))
            
    def _display_results(self, result):
        """Display scan results in UI."""
        scan_data = result["scan_data"]
        risk_assessments = result["risk_assessments"]
        
        # Update summary
        scan_info = scan_data.get('scan_info', {})
        summary_text = f"""
Target: {scan_info.get('target', 'Unknown')}
Hosts Found: {len(scan_data.get('hosts', []))}
Hosts Up: {scan_info.get('numhosts_up', 0)}
Total Risk Assessments: {len(risk_assessments)}

Risk Distribution:
"""
        risk_counts = {}
        total_score = 0
        for assessment in risk_assessments:
            risk_level = assessment.overall_risk.value
            risk_counts[risk_level] = risk_counts.get(risk_level, 0) + 1
            total_score += assessment.risk_score
            
        for level in ['critical', 'high', 'medium', 'low', 'info']:
            count = risk_counts.get(level, 0)
            if count > 0:
                summary_text += f"  {level.capitalize()}: {count}\n"
                
        avg_score = total_score / len(risk_assessments) if risk_assessments else 0
        summary_text += f"\nAverage Risk Score: {avg_score:.1f}/100"
        
        self.summary_text.delete(1.0, tk.END)
        self.summary_text.insert(1.0, summary_text)
        
        # Update tree
        for assessment in risk_assessments:
            # Find host in scan data
            hosts = scan_data.get('hosts', [])
            host_data = next(
                (h for h in hosts if h.get('ip') == assessment.host_ip),
                None
            )
            
            open_ports = len([p for p in host_data.get('ports', []) if p.get('state') == 'open']) if host_data else 0
            vuln_count = len(assessment.vulnerabilities)
            
            # Risk level color
            risk_level = assessment.overall_risk.value.upper()
            
            host_status = host_data.get('status', 'unknown') if host_data else 'unknown'
            
            item = self.results_tree.insert(
                '',
                tk.END,
                values=(
                    assessment.host_ip,
                    host_status,
                    risk_level,
                    f"{assessment.risk_score:.1f}",
                    open_ports,
                    vuln_count
                ),
                tags=(assessment.overall_risk.value,)
            )
            
        # Configure tag colors
        self.results_tree.tag_configure('critical', background='#ffebee')
        self.results_tree.tag_configure('high', background='#fff3e0')
        self.results_tree.tag_configure('medium', background='#fff9c4')
        self.results_tree.tag_configure('low', background='#e3f2fd')
        self.results_tree.tag_configure('info', background='#f5f5f5')
        
        # Switch to results tab
        self.notebook.select(1)  # Output tab
        self.root.after(100, lambda: self.notebook.select(2))  # Results tab
        
    def _display_reports(self, reports):
        """Display report information."""
        if not reports:
            return
            
        report_text = "Generated Reports:\n\n"
        for fmt, path in reports.items():
            report_text += f"{fmt.upper()}: {path}\n"
            
        self.report_info_text.delete(1.0, tk.END)
        self.report_info_text.insert(1.0, report_text)
        
        # Enable report buttons
        self.html_btn.config(state=tk.NORMAL)
        self.json_btn.config(state=tk.NORMAL)
        self.csv_btn.config(state=tk.NORMAL)
        
    def _show_host_details(self, event):
        """Show detailed information for selected host."""
        selection = self.results_tree.selection()
        if not selection:
            return
            
        item = self.results_tree.item(selection[0])
        host_ip = item['values'][0]
        
        if not self.current_results:
            return
            
        # Find assessment for this host
        assessment = next(
            (a for a in self.current_results['risk_assessments'] if a.host_ip == host_ip),
            None
        )
        
        if not assessment:
            return
            
        # Create details window
        details_window = tk.Toplevel(self.root)
        details_window.title(f"Host Details: {host_ip}")
        details_window.geometry("700x600")
        
        # Create notebook for details
        details_notebook = ttk.Notebook(details_window, padding="10")
        details_notebook.pack(fill=tk.BOTH, expand=True)
        
        # General info tab
        general_frame = ttk.Frame(details_notebook, padding="10")
        details_notebook.add(general_frame, text="General")
        
        info_text = f"""
Host IP: {assessment.host_ip}
Hostname: {assessment.hostname or 'N/A'}
Overall Risk: {assessment.overall_risk.value.upper()}
Risk Score: {assessment.risk_score:.1f}/100

Vulnerabilities Found: {len(assessment.vulnerabilities)}
Risky Services: {len(assessment.risky_services)}
"""
        
        ttk.Label(general_frame, text=info_text, font=('Segoe UI', 10)).pack(anchor=tk.W)
        
        # Vulnerabilities tab
        vuln_frame = ttk.Frame(details_notebook, padding="10")
        details_notebook.add(vuln_frame, text="Vulnerabilities")
        
        if assessment.vulnerabilities:
            vuln_text = scrolledtext.ScrolledText(vuln_frame, font=('Consolas', 9))
            vuln_text.pack(fill=tk.BOTH, expand=True)
            
            for vuln in assessment.vulnerabilities:
                vuln_text.insert(tk.END, f"CVE: {vuln.cve_id}\n")
                vuln_text.insert(tk.END, f"Severity: {vuln.severity.value.upper()}\n")
                vuln_text.insert(tk.END, f"CVSS Score: {vuln.cvss_score}\n")
                vuln_text.insert(tk.END, f"Description: {vuln.description}\n")
                vuln_text.insert(tk.END, f"Service: {vuln.affected_service}\n")
                vuln_text.insert(tk.END, "-" * 60 + "\n\n")
        else:
            ttk.Label(vuln_frame, text="No vulnerabilities detected.", font=('Segoe UI', 10)).pack()
        
        # Recommendations tab
        rec_frame = ttk.Frame(details_notebook, padding="10")
        details_notebook.add(rec_frame, text="Recommendations")
        
        if assessment.recommendations:
            rec_text = scrolledtext.ScrolledText(rec_frame, font=('Segoe UI', 10))
            rec_text.pack(fill=tk.BOTH, expand=True)
            
            for i, rec in enumerate(assessment.recommendations, 1):
                rec_text.insert(tk.END, f"{i}. {rec}\n\n")
        else:
            ttk.Label(rec_frame, text="No specific recommendations.", font=('Segoe UI', 10)).pack()
            
    def _open_html_report(self):
        """Open HTML report in browser."""
        if self.current_reports and 'html' in self.current_reports:
            webbrowser.open(f"file://{Path(self.current_reports['html']).absolute()}")
        else:
            messagebox.showinfo("Info", "No HTML report available.")
            
    def _open_json_report(self):
        """Open JSON report."""
        if self.current_reports and 'json' in self.current_reports:
            os.system(f"xdg-open '{self.current_reports['json']}'" if os.name != 'nt' else f"start '{self.current_reports['json']}'")
        else:
            messagebox.showinfo("Info", "No JSON report available.")
            
    def _open_csv_report(self):
        """Open CSV report."""
        if self.current_reports and 'csv' in self.current_reports:
            os.system(f"xdg-open '{self.current_reports['csv']}'" if os.name != 'nt' else f"start '{self.current_reports['csv']}'")
        else:
            messagebox.showinfo("Info", "No CSV report available.")
            
    def _open_reports_folder(self):
        """Open reports folder."""
        output_dir = Path(self.output_dir_var.get())
        output_dir.mkdir(parents=True, exist_ok=True)
        os.system(f"xdg-open '{output_dir}'" if os.name != 'nt' else f"explorer '{output_dir}'")
    


def main():
    """Launch GUI application."""
    root = tk.Tk()
    app = SecurityScannerGUI(root)
    root.mainloop()


if __name__ == "__main__":
    main()


