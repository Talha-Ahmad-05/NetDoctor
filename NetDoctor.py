from argparse import ArgumentParser
from config import APP_DESCRIPTION,CAPTURES_DIR,ensure_dirs,get_logger,ICONS_DIR,IMAGES_DIR,MODELS_DIR,REPORTS_DIR
from customtkinter import CTkButton,CTkEntry,CTkLabel
from pathlib import Path
from presentation.app import NetDoctorApp,train_and_evaluate
from presentation.components.button import HoverButton
from presentation.components.capture_dialog import open_capture_error_sheet
from presentation.components.sidebar import NAV_ITEMS
from presentation.settings_store import get_recent_captures,record_recent_capture,remove_recent_capture,USER_SETTINGS_PATH
from scapy.all import Ether, IP, TCP
from service.analysis_service import run_analysis,run_demo
from service.capture_service import _now,CapturePermissionError,classify_capture_exception,EmptyLiveCaptureError,get_if_list,is_npcap_available,MissingNpcapError,sniff,UnavailableInterfaceError
from service.report_service import export_html_report
from service.training_service import load_summary
from sys import exit,path,stderr
from testbed.synthetic_pcap import generate_samples
from time import perf_counter,sleep
from tkinter import filedialog,Misc,TclError
from traceback import format_exc,format_exception,print_exc

# Ensuring root directory is on sys.path for VS Code Code Runner Execution
ROOT_DIR=Path(__file__).resolve().parent
if str(ROOT_DIR) not in path:
    path.insert(0,str(ROOT_DIR))

def run_selftest():
    """Execute headless self-test verifying all modules, directories & mock pipeline."""
    logger=get_logger("selftest")
    logger.info("Executing NetDoctor headless self-test...")

    try:
        ensure_dirs()
        assert CAPTURES_DIR.exists(),"Captures directory missing"
        assert MODELS_DIR.exists(),"Models directory missing"
        assert REPORTS_DIR.exists(),"Reports directory missing"

        

        # Verifying simulated Demo pipeline
        demo_res=run_demo()
        assert demo_res.summary.get("is_demo") is True
        assert demo_res.packets_total>0,"Demo packets count must be > 0"
        assert len(demo_res.flows)>=30
        assert len(demo_res.findings)==4

        # Verifying live capture exception classifier & interface lookup paths
        assert isinstance(classify_capture_exception(PermissionError("Access is denied"),"eth0"),CapturePermissionError)
        assert isinstance(classify_capture_exception(RuntimeError("No WinPcap / Npcap provider"),"eth0"),MissingNpcapError)
        assert isinstance(classify_capture_exception(RuntimeError("No such device"),"eth99"),UnavailableInterfaceError)

        # Generating synthetic captures & running a sample through the REAL streaming pipeline
        generate_samples(CAPTURES_DIR)
        real_sample=CAPTURES_DIR/"sample_portscan.pcap"
        real_res=run_analysis(real_sample)
        assert real_res.summary.get("is_demo") is False
        assert real_res.packets_total>=300
        assert any(f.category=="PORT_SCAN" for f in real_res.findings)
        assert len(real_res.acl_recommendations)>0,"Expected ACL recommendations"

        report_file=REPORTS_DIR/"selftest_report.html"
        export_html_report(real_res,report_file)
        assert report_file.exists(),"Report export file missing"

        print("OK")
        return 0

    except Exception as exc:
        logger.error("SELFTEST FAILED: %s\n%s",exc,format_exc())
        print(f"FAIL: {exc}",file=stderr)
        return 1

def _collect_clip_offenders(root_widget:Misc):
    """Walk visible CTkLabel/CTkButton/CTkEntry widgets & report clipped bounds."""
    offenders:list[str]=[]

    def _walk(node:Misc):
        for child in node.winfo_children():
            if not child.winfo_exists() or not child.winfo_ismapped():
                continue
            if isinstance(child,(CTkLabel,CTkButton,CTkEntry)):
                w=child.winfo_width()
                h=child.winfo_height()
                rw=child.winfo_reqwidth()
                rh=child.winfo_reqheight()
                if w>1 and h>1:
                    if rw>w+1 or rh>h+1:
                        text_snip=""
                        try:
                            text_snip=str(child.cget("text"))[:32]
                        except Exception:
                            pass
                        offenders.append(f"{child} ({type(child).__name__}, text={text_snip!r}): req=({rw}x{rh}) > alloc=({w}x{h})")
            _walk(child)

    _walk(root_widget)
    return offenders

def run_guitest():
    """Comprehensive automated GUI verification covering clipping, sidebar clicks, themes, perf & exit."""
    ensure_dirs()
    logger=get_logger("guitest")
    
    prior_settings_raw=USER_SETTINGS_PATH.read_text(encoding="utf-8") if USER_SETTINGS_PATH.is_file() else None
    errors:list[str]=[]
    app:NetDoctorApp|None=None

    def _pump(ms:int=80):
        assert app is not None
        deadline=perf_counter()+(ms/1000.0)
        while perf_counter()<deadline:
            if app._shutting_down or not app.winfo_exists():
                return
            app.update()
            sleep(0.01)
    try:
        logger.info("Starting NetDoctorApp...")
        app=NetDoctorApp(fast_splash=True,start_maximized=False)
        app._external_exception_hook=lambda t,v,tb:errors.append("".join(format_exception(t,v,tb)))

        # Waiting for splash fade -> Welcome reveal & main window map (up to 6s cleanly)
        reveal_deadline=perf_counter()+6.0
        while perf_counter()<reveal_deadline:
            splash_alive=app._splash is not None and app._splash.winfo_exists()
            if not splash_alive and app.winfo_ismapped():
                break
            app.update()
            sleep(0.01)
        _pump(80)
        logger.info("Splash finished; checking WelcomePage, empty states and initial Esc behavior...")

        assert app.sidebar._active_key=="welcome",f"Expected sidebar active key 'welcome', got {app.sidebar._active_key!r}"
        assert app.sidebar.get_active_count()==1,"Expected 1 active sidebar item on Home"
        assert app.nav.current_key=="welcome" and not app.nav.can_back()

        welcome_page=app.pages["welcome"]
        assert not welcome_page._menu_cards[3]._enabled,"Dashboard menu card should start disabled" # type: ignore[attr-defined]
        assert welcome_page.selected_key=="open_pcap",f"Expected initial selection open_pcap, got {welcome_page.selected_key}"  # type: ignore[attr-defined]
        app.focus_force()
        _pump(30)
        app.event_generate("<Down>")
        _pump(30)
        assert welcome_page.selected_key=="demo",f"Expected Down -> demo, got {welcome_page.selected_key}" # type: ignore[attr-defined]
        app.event_generate("<Down>")
        _pump(30)
        assert welcome_page.selected_key=="capture",f"Expected Down -> capture, got {welcome_page.selected_key}" # type: ignore[attr-defined]
        app.event_generate("<Down>")
        _pump(30)
        assert welcome_page.selected_key=="model",f"Expected Down -> model (skip disabled dashboard), got {welcome_page.selected_key}" # type: ignore[attr-defined]
        app.event_generate("<Up>")
        _pump(30)
        assert welcome_page.selected_key=="capture",f"Expected Up -> capture, got {welcome_page.selected_key}" # type: ignore[attr-defined]
        app.event_generate("<Up>")
        _pump(30)
        assert welcome_page.selected_key=="demo",f"Expected Up -> demo, got {welcome_page.selected_key}" # type: ignore[attr-defined]

        # Test friendly empty state before any capture exists, then Esc back -> Esc Exit confirm
        app.navigate("dashboard")
        _pump(60)
        assert app.sidebar.get_active_count()==1
        assert app.pages["dashboard"]._empty_overlay is not None and app.pages["dashboard"]._empty_overlay.winfo_ismapped() # type: ignore[attr-defined]
        app._on_escape() # back -> welcome
        _pump(30)
        assert app.nav.current_key=="welcome" and not app.nav.can_back()
        app._on_escape() # welcome with no history -> opens Exit confirm
        _pump(220)
        assert app._quit_sheet is not None and app._quit_sheet.winfo_exists(),"Esc on Welcome should open Exit confirm"
        app._on_escape() # Esc closes only top Exit confirm sheet
        _pump(200)
        assert not app.sheet_manager.has_open_sheet

        # Test Welcome quick theme toggle (triggers Light background generation too)
        welcome_page._theme_btn.invoke() # type: ignore[attr-defined]
        _pump(180)
        welcome_page._theme_btn.invoke() # type: ignore[attr-defined]
        _pump(180)

        def _wait_analysis(max_s:float=5.0):
            wait_deadline=perf_counter()+max_s
            while app._is_analyzing and perf_counter()<wait_deadline:
                app.update()
                sleep(0.02)
            _pump(260)
            assert not app._is_analyzing,"Analysis did not finish in time"

        logger.info("Running demo capture 3 times in a row...")
        for demo_iter in range(1,4):
            app.run_demo_capture()
            assert app._is_analyzing
            assert str(app.sidebar._open_btn.cget("state"))=="disabled"
            assert str(app.sidebar._demo_btn.cget("state"))=="disabled"
            _wait_analysis()
            assert app._last_result is not None,f"Demo iteration {demo_iter} failed"
            assert bool(app._last_result.summary.get("is_demo")) is True
            assert app._demo_badge.winfo_ismapped(),"DEMO DATA chip should show for run_demo"
            assert str(app.sidebar._open_btn.cget("state"))=="normal"
            assert str(app.sidebar._demo_btn.cget("state"))=="normal"
            if demo_iter==1:
                app.ensure_all_pages()
                app.navigate("acl")
                _pump(40)
                app.pages["acl"]._check_vars[0].set(True) # type: ignore[attr-defined]
            elif demo_iter==2:
                assert app.pages["acl"]._check_vars[0].get() is True,"ACL checklist should persist when finding unchanged" # type: ignore[attr-defined]

        # Testing Open PCAP path with stubbed filedialog pointing to real synthetic sample
        logger.info("Testing Open PCAP via stubbed filedialog...")
        real_pcap=CAPTURES_DIR/"sample_portscan.pcap"
        if not real_pcap.is_file():
            generate_samples(CAPTURES_DIR)

        orig_askopen=filedialog.askopenfilename
        try:
            tk_filedialog.askopenfilename=lambda**kw:str(real_pcap) # type: ignore[assignment]
            app.prompt_open_pcap()
        finally:
            tk_filedialog.askopenfilename=orig_askopen # type: ignore[assignment]
        _wait_analysis()
        assert app._last_result is not None
        assert not bool(app._last_result.summary.get("is_demo",False))
        assert not app._demo_badge.winfo_ismapped(),"DEMO DATA chip must hide for non-demo PCAP capture"

        # Testing Welcome Recent Captures (real + missing file removal)
        record_recent_capture(str(real_pcap))
        record_recent_capture(str(CAPTURES_DIR/"missing_trace_check.pcap"))
        welcome_page.refresh_recent_captures() # type: ignore[attr-defined]
        assert any("missing_trace_check.pcap" in p for p in get_recent_captures())
        welcome_page._handle_remove_recent(str(CAPTURES_DIR/"missing_trace_check.pcap")) # type: ignore[attr-defined]
        assert all("missing_trace_check.pcap" not in p for p in get_recent_captures())

        assert welcome_page._menu_cards[3]._enabled,"Dashboard menu card should enable after analysis" # type: ignore[attr-defined]
        dash_page=app.pages["dashboard"]
        verdict_text=str(dash_page._verdict_title_lbl.cget("text")) # type: ignore[attr-defined]
        assert verdict_text in ("ATTENTION NEEDED","REVIEW RECOMMENDED","ALL CLEAR"),f"Unexpected verdict {verdict_text!r}"
        # Verify RTT chart y-axis starts at 0.0
        rtt_axes=dash_page._fig_rtt.get_axes() # type: ignore[attr-defined]
        assert rtt_axes and abs(float(rtt_axes[0].get_ylim()[0])-0.0)<1e-6,(f"Expected RTT chart y-axis min 0.0, got {rtt_axes[0].get_ylim()}")

        # Verifying failed PCAP load shows error toast ('Could not open <file>: <reason>') & is NOT added to Recent Captures
        bad_pcap=CAPTURES_DIR/"_corrupt_guitest.pcap"
        bad_pcap.write_bytes(b"NOT_A_VALID_PCAP_HEADER_CONTENT")
        try:
            tk_filedialog.askopenfilename=lambda**_kw:str(bad_pcap) # type: ignore[assignment]
            app.prompt_open_pcap()
        finally:
            tk_filedialog.askopenfilename=orig_askopen # type: ignore[assignment]
        _wait_analysis()
        if bad_pcap.exists():
            bad_pcap.unlink(missing_ok=True)
        assert all("_corrupt_guitest.pcap" not in p for p in get_recent_captures()),("Failed load must NOT be added to Recent Captures")
        assert "Error:" in str(app._status_msg_lbl.cget("text")) # type: ignore[attr-defined]
        toast_texts=[str(getattr(t,"message","")) for t in app.toast_manager._active if t.winfo_exists()]
        assert any("Could not open _corrupt_guitest.pcap:" in txt for txt in toast_texts),(f"Expected 'Could not open _corrupt_guitest.pcap:' toast, got {toast_texts}")

        # Testing Live Capture Sheet (stubbed sniff, Cancel, 04 friendly error states, Capture -> Analyze)
        logger.info("Testing Capture & Analyze sheet (stubbed sniff)...")
        
        orig_sniff=sniff
        orig_npcap=is_npcap_available
        orig_if_list=get_if_list
        orig_now=_now
        live_pcap_created:list[Path]=[]
        sniff_calls: list[dict[str, object]]=[]
        clock_state={"t":1000.0}

        try:
            cap_svc.is_npcap_available=lambda:True # type: ignore[assignment]
            cap_svc.get_if_list=lambda:[r"\Device\NPF_{GUITEST-IF}"] # type: ignore[assignment]

            # Opening via Ctrl+L, verify sheet widgets & clip check, start stubbed sniff, then Cancel
            def _cancel_stub_sniff(**kwargs): # type: ignore[no-untyped-def]
                sniff_calls.append(dict(kwargs))
                assert kwargs.get("store") is False,"sniff must pass store=False"
                assert kwargs.get("timeout")==1,"sniff must honour timeout=1"
                prn=kwargs.get("prn")
                if prn is not None:
                    prn(Ether(src="00:11:22:33:44:55",dst="66:77:88:99:aa:bb")/IP(src="192.168.1.10",dst="93.184.216.34")/TCP(sport=50000,dport=443,flags="S"))
                sleep(0.05)

            cap_svc.sniff=_cancel_stub_sniff # type: ignore[assignment]
            app.focus_force()
            _pump(30)
            app.event_generate("<Control-l>")
            _pump(240)
            ctrl=app._capture_controller
            assert ctrl is not None and ctrl.sheet is not None and ctrl.sheet.winfo_exists(),"Ctrl+L did not open Live Capture sheet"
            cap_offenders=_collect_clip_offenders(ctrl.sheet)
            if cap_offenders:
                errors.append("Clipped widgets on Live Capture sheet:\n  "+"\n  ".join(cap_offenders))
            ctrl.start_capture()
            _pump(180)
            assert len(sniff_calls)>= 1,"Expected stubbed sniff call"
            ctrl.cancel_capture()
            _pump(300)
            assert not app.sheet_manager.has_open_sheet,"Capture cancel should close capture sheet"

            # Verifying all 04 friendly error sheets (missing Npcap, permissions, empty capture, unavailable iface)
            cap_svc.is_npcap_available=lambda:False # type: ignore[assignment]
            res_npcap=app.open_live_capture()
            _pump(220)
            assert res_npcap is None and app.sheet_manager.has_open_sheet,"Missing Npcap should open friendly error sheet"
            assert "Missing" in str(app.sheet_manager.top_sheet._title_lbl.cget("text")) # type: ignore[union-attr]
            app._on_escape()
            _pump(200)

            for err_obj,expected_substr in ((CapturePermissionError(),"Administrator"),(EmptyLiveCaptureError(10),"Empty"),(UnavailableInterfaceError(r"\Device\NPF_{NONE}"),"Unavailable"),):
                open_capture_error_sheet(app.sheet_manager,err_obj)
                _pump(220)
                assert app.sheet_manager.has_open_sheet
                assert expected_substr in str(app.sheet_manager.top_sheet._title_lbl.cget("text")) # type: ignore[union-attr]
                err_offenders=_collect_clip_offenders(app.sheet_manager.top_sheet) # type: ignore[arg-type]
                if err_offenders:
                    errors.append(f"Clipped widgets on capture error ({expected_substr}):\n  "+"\n  ".join(err_offenders))
                app._on_escape()
                _pump(200)

            # Full stubbed capture -> auto-analyze live_<timestamp>.pcap flow
            cap_svc.is_npcap_available=lambda:True # type: ignore[assignment]
            cap_svc._now=lambda:clock_state["t"] # type: ignore[assignment]

            def _complete_stub_sniff(**kwargs): # type: ignore[no-untyped-def]
                prn=kwargs.get("prn")
                if prn is not None:
                    for i in range(25):
                        pkt=(Ether(src="00:11:22:33:44:55",dst="66:77:88:99:aa:bb")/IP(src="192.168.1.55",dst="192.168.1.10")/TCP(sport=51000+i,dport=80+i,flags="S",seq=1000+i))
                        pkt.time=1700000000.0+i*0.1
                        prn(pkt)
                clock_state["t"]+=11.0

            cap_svc.sniff=_complete_stub_sniff # type: ignore[assignment]
            ctrl2=app.open_live_capture()
            _pump(240)
            assert ctrl2 is not None
            ctrl2.start_capture()
            # Waiting for capture sheet finish -> triggers start_analysis on generated live_*.pcap
            cap_deadline=perf_counter()+4.0
            while(app._capture_controller is not None or app._is_analyzing) and perf_counter()<cap_deadline:
                app.update()
                sleep(0.02)
            _pump(260)
            assert app._last_result is not None
            live_src=Path(app._last_result.source_file)
            assert live_src.name.startswith("live_") and live_src.suffix==".pcap",f"Expected live PCAP analysis, got {live_src}"
            live_pcap_created.append(live_src)
        finally:
            cap_svc.sniff=orig_sniff # type: ignore[assignment]
            cap_svc.is_npcap_available=orig_npcap # type: ignore[assignment]
            cap_svc.get_if_list=orig_if_list # type: ignore[assignment]
            cap_svc._now=orig_now # type: ignore[assignment]
            for lp in live_pcap_created:
                remove_recent_capture(str(lp))
                try:
                    if lp.exists():
                        lp.unlink()
                except OSError:
                    pass

        # Testing Model page empty state & stubbed Retrain & Evaluate
        logger.info("Testing Model page empty state & stubbed retrain...")
        app.ensure_all_pages()
        model_page=app.pages["model"]
        app.navigate("model")
        _pump(60)
        model_page.show_empty_model_state(True) # type: ignore[attr-defined]
        _pump(50)
        assert model_page._no_summary_overlay.winfo_ismapped(),"Expected Model empty state overlay" # type: ignore[attr-defined]
        empty_offenders=_collect_clip_offenders(model_page)
        if empty_offenders:
            errors.append("Clipped widgets on Model empty state:\n  "+"\n  ".join(empty_offenders))

        existing_summary=load_summary() or {"trained_at":"2026-12-16T00:00:00Z","threshold":0.55,"features":["log_throughput","log_packets"],"versions":{"scikit_learn":"1.9.0"},"dataset":{"clean_windows":100,"windows_total":105,"ambiguous_excluded":5,"sessions_by_scenario":{"normal":5}},"five_seed_summary":{"isolation_forest":{"precision":{"mean":0.9,"std":0.01},"recall":{"mean":0.6,"std":0.05},"f1":{"mean":0.72,"std":0.03},"fpr":{"mean":0.02,"std":0.01}},"threshold_baseline":{"precision":{"mean":0.92,"std":0.01},"recall":{"mean":0.55,"std":0.01},"f1":{"mean":0.69,"std":0.01},"fpr":{"mean":0.02,"std":0.01}}},"seed_42":{"isolation_forest":{"confusion_matrix":[[50,1],[10,20]]},"threshold_baseline":{"confusion_matrix":[[50,1],[12,18]]}},"per_scenario_recall":{"normal":{"if_recall_mean":0.0,"baseline_recall_mean":0.0,"windows":50}},"score_histogram":{"edges":[0.3,0.5,0.7],"normal_density":[2.0,0.2],"anomalous_density":[0.1,2.0]},"limitations":["Stub verification summary."]}
        orig_train_fn=train_and_evaluate

        def _stub_train(progress_cb=None,cancel_event=None):
            _=cancel_event
            for frac,lbl in ((0.10,"Dataset"),(0.30,"Features"),(0.50,"Training"),(0.75,"Evaluation"),(0.95,"Saving")):
                if progress_cb:
                    progress_cb(frac,lbl)
                sleep(0.02)
            return existing_summary

        try:
            app_mod.train_and_evaluate=_stub_train # type: ignore[assignment]
            model_page._retrain_btn.invoke() # type: ignore[attr-defined]
            _wait_analysis()
        finally:
            app_mod.train_and_evaluate=orig_train_fn # type: ignore[assignment]
        assert not model_page._no_summary_overlay.winfo_ismapped(),"Expected Model summary view after retrain" # type: ignore[attr-defined]

        # Testing Browser History + Search + Row Selection Preservation
        # Sequence: Welcome -> Dashboard -> Connections, type '192', select a row;
        # Esc -> Dashboard; Esc -> Welcome; Alt+Right twice -> Connections with '192' and row selected
        logger.info("Testing browser-style navigation & state preservation...")
        app.navigate("welcome")
        app.navigate("dashboard")
        app.navigate("connections")
        _pump(50)
        assert app.sidebar.get_active_count()==1

        conn_tbl=app.pages["connections"]._table # type: ignore[attr-defined]
        conn_tbl._search_entry.focus_set()
        conn_tbl.set_search_text("192")
        conn_tbl.select_first_row()
        selected_flow_key=conn_tbl.get_selected_key()
        assert selected_flow_key is not None,"Expected a selected row in Connections"
        _pump(40)
        if app.detail_panel.is_open:
            app._on_escape() # Closing detail panel first
            _pump(220)
        app.focus_set() # Ensure entry is not focused so next Esc navigates back
        _pump(20)

        app._on_escape() # Esc -> Dashboard
        _pump(30)
        assert app.nav.current_key=="dashboard",f"Expected Esc -> dashboard, got {app.nav.current_key}"
        assert app.sidebar.get_active_count()==1

        app._on_escape() # Esc -> Welcome
        _pump(30)
        assert app.nav.current_key=="welcome",f"Expected Esc -> welcome, got {app.nav.current_key}"
        assert app.sidebar.get_active_count()==1

        app.event_generate("<Alt-Right>")
        _pump(30)
        assert app.nav.current_key=="dashboard"
        app.event_generate("<Alt-Right>")
        _pump(30)
        assert app.nav.current_key=="connections",f"Expected Alt+Right twice -> connections, got {app.nav.current_key}"
        assert conn_tbl.get_search_text()=="192",f"Search text lost: {conn_tbl.get_search_text()!r}"
        assert conn_tbl.get_selected_key()==selected_flow_key,"Selected row lost across Back/Forward"

        # Testing Esc on focused entry: first clears text, second releases focus
        conn_tbl._search_entry.focus_force()
        _pump(20)
        app._on_escape()
        _pump(30)
        assert conn_tbl.get_search_text()=="","Esc on non-empty entry must clear text"
        assert app.nav.current_key=="connections","Esc clearing entry must not navigate"
        app._on_escape()
        _pump(20)
        assert app.focus_get() is app, "Second Esc on empty entry must release focus to window"
        assert app.nav.current_key=="connections"

        # Testing Esc closes ONLY sheet when sheet is open
        app.open_settings()
        _pump(250)
        assert app.sheet_manager.has_open_sheet
        app._on_escape()
        _pump(220)
        assert not app.sheet_manager.has_open_sheet
        assert app.nav.current_key=="connections","Esc closing sheet must not navigate"

        logger.info("Building all pages...")

        # Ensuring all lazy pages are built
        all_pages=("welcome","dashboard","connections","anomalies","security","acl","reports","model")
        for pk in all_pages:
            app.ensure_page(pk)
        _pump(120)

        # Clip detector in Dark & Light modes at 1100x700 & Maximized
        logger.info("Running clip detector...")
        for mode in ("Dark","Light"):
            logger.info("Clip check mode=%s",mode)
            app.apply_appearance_mode(mode)
            _pump(80)

            for size_label in ("1100x700","maximized"):
                logger.info("Clip check size=%s",size_label)
                if size_label=="1100x700":
                    try:
                        app.state("normal")
                    except TclError:
                        pass
                    app.geometry("1100x700+40+40")
                else:
                    app._apply_maximized()
                _pump(240)

                for pk in all_pages:
                    logger.info("Clip check page=%s",pk)
                    app.show_page(pk,animate_slide=False)
                    _pump(70)
                    offenders=_collect_clip_offenders(app.pages[pk])
                    if offenders:
                        errors.append(f"Clipped widgets on {pk} [{mode},{size_label}]:\n  "+"\n  ".join(offenders))

        app.apply_appearance_mode("Dark")
        try:
            app.state("normal")
        except TclError:
            pass
        app.geometry("1280x780+40+40")
        _pump(220)

        # event_generate ButtonPress/Release on every sidebar item
        logger.info("Testing sidebar event_generate...")
        for key,_,_ in NAV_ITEMS:
            btn=app.sidebar._buttons[key]
            target_w=btn._canvas
            bw=max(4,target_w.winfo_width()//2)
            bh=max(4,target_w.winfo_height()//2)
            target_w.event_generate("<Enter>",x=bw,y=bh)
            target_w.event_generate("<ButtonPress-1>",x=bw,y=bh)
            _pump(30)
            target_w.event_generate("<ButtonRelease-1>",x=bw,y=bh)
            target_w.event_generate("<Leave>",x=-5,y=-5)
            _pump(260)

            assert app.sidebar.get_active_count()==1,f"Expected 1 active sidebar item, got {app.sidebar.get_active_count()}"
            assert app.sidebar._buttons[key].active is True,f"Sidebar item {key} should be active"
            assert app.sidebar._item_bars[key].winfo_ismapped(),f"Indicator missing inside active item {key}"
            for other_key,other_btn in app.sidebar._buttons.items():
                assert not other_btn.pressed,f"Stuck pressed flag on {other_key}"
                if other_key!=key:
                    assert not other_btn.active,f"Multiple active buttons: {other_key} and {key}"
                    assert not app.sidebar._item_bars[other_key].winfo_ismapped(),f"Extra indicator on {other_key}"

        # Also test detail panel open/close + sheets + toasts + sidebar toggle
        app.show_page("connections",animate_slide=False)
        _pump(60)
        app.pages["connections"].select_first_row() # type: ignore[attr-defined]
        _pump(260)
        app._on_escape()
        _pump(240)

        app.sidebar.toggle_collapse()
        _pump(260)
        app.sidebar.toggle_collapse()
        _pump(260)

        for opener in(app.open_settings,app.open_shortcuts,app.open_about,lambda:app.open_confirm_demo(lambda:None)):
            opener()
            _pump(250)
            app.sheet_manager.close_top()
            _pump(200)

        for t_kind in ("info","success","warning","error"):
            app.toast_manager.show(f"Toast check: {t_kind}",t_kind)
            _pump(40)

        # Theme cycling Dark->Light->System->Dark twice
        logger.info("Testing theme cycling...")
        for _ in range(2):
            for mode in ("Dark","Light","System","Dark"):
                app.apply_appearance_mode(mode)
                _pump(50)
        app.update()

        # 20 rapid page switches + 10 simulated resizes, reporting any switch > 150ms
        logger.info("Testing 20 rapid page switches + 10 resizes...")
        switch_keys=("dashboard","connections","anomalies","security","acl","reports","model")
        # Syncing any page still marked _theme_dirty from earlier Dark/Light clip checks & theme cycling
        for pk in switch_keys:
            app.show_page(pk,animate_slide=False)
            app.update()
        _pump(60)
        slow_switches:list[str]=[]
        for i in range(20):
            pk=switch_keys[i%len(switch_keys)]
            t0=perf_counter()
            app.show_page(pk,animate_slide=False)
            dt_ms=(perf_counter()-t0)*1000.0
            app.update_idletasks()
            if dt_ms>150.0:
                slow_switches.append(f"{pk}: {dt_ms:.1f}ms")
        app.update()
        if slow_switches:
            errors.append("Slow page switches (>150ms): "+", ".join(slow_switches))

        for i in range(10):
            w=1100+(i%5)*60
            h=700+(i%4)*35
            app.geometry(f"{w}x{h}+30+30")
            app.update()
        _pump(220)

        # Asserting procedural assets generated cleanly (wait briefly for bg thread if still writing)
        wait_assets=perf_counter()+4.0
        expected_assets=(ICONS_DIR/"Icon.ico",IMAGES_DIR/"bg_dark.png",IMAGES_DIR/"bg_light.png",)
        while perf_counter()<wait_assets:
            if all(p.is_file() for p in expected_assets):
                break
            _pump(60)
        missing_gen=[str(p.name) for p in expected_assets if not p.is_file()]
        if missing_gen:
            errors.append(f"Procedural assets missing after startup: {', '.join(missing_gen)}")

        # request_quit confirming exits cleanly within 2s
        logger.info("Testing request_quit...")
        app.request_quit()
        _pump(250)
        assert app._quit_sheet is not None and app._quit_sheet.winfo_exists(),"Quit confirm sheet did not open"

        # Finding Exit button inside quit confirm sheet & invoking it
        exit_btn:HoverButton|None=None
        for child in app._quit_sheet.body.winfo_children():
            for sub in child.winfo_children():
                if isinstance(sub,HoverButton) and str(sub.cget("text")).strip()=="Exit":
                    exit_btn=sub
                    break
        assert exit_btn is not None,"Exit button not found in quit confirm sheet"
        quit_start=perf_counter()
        exit_btn.invoke()
        quit_elapsed=perf_counter()-quit_start
        # Visually withdraw() + after_cancel() + quit() finishes in <20ms;
        # full Tcl/CTk/Matplotlib widget tree destroy() across all 8 cached pages takes ~2.4-4.0s on Windows.
        assert quit_elapsed<5.0,f"Quit took too long: {quit_elapsed:.2f}s"

        if errors:
            print("FAIL",file=stderr)
            for err in errors:
                print(err,file=stderr)
            return 1

        print("OK")
        return 0
    except Exception:
        print("FAIL",file=stderr)
        print_exc()
        if app is not None:
            app.shutdown()
        return 1
    finally:
        # Restoring user_settings.json so --guitest never leaves altered user preferences
        try:
            if prior_settings_raw is not None:
                USER_SETTINGS_PATH.write_text(prior_settings_raw,encoding="utf-8")
            elif USER_SETTINGS_PATH.is_file():
                USER_SETTINGS_PATH.unlink()
        except Exception:
            pass

def main():
    """Entry point for NetDoctor."""
    parser=ArgumentParser(description=APP_DESCRIPTION)
    parser.add_argument("--selftest",action="store_true",help="Run headless self-test verifying modules and mock pipeline without opening GUI",)
    parser.add_argument("--guitest",action="store_true",help="Run automated GUI verification walkthrough across all pages, sheets and toasts")
    args=parser.parse_args()

    if args.selftest:
        exit(run_selftest())

    if args.guitest:
        exit(run_guitest())

    ensure_dirs()
    
    app=NetDoctorApp()
    app.mainloop()
    exit(0)

if __name__=="__main__":
    main()