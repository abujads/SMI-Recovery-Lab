import tkinter as tk
from tkinter import ttk, filedialog, messagebox
import json, threading, queue
from external_session import import_evidence, inventory_exports
from native_flash import CONFIRM
from mpisp import CONFIRM_UPLOAD
from manual_mpisp import live_upload, live_flash
from mpisp_info import live_info, CONFIRM_INFO
from two_stage import live_stage2, live_inspect_state
from loader_inspect import inspect_bin
from logview import render_report, render_hex, manual_upload_status
from transport import scan_windows, probe_selected
from catalog import find_nand
from recovery import inspect_dump
from translator import reconstruct
from imaging import image_disk, copy_image
from disk_image import inspect_image
from extractor import extract_fat, extract_tsk, carve
from tkinter import simpledialog
from metadata import inspect_metadata, compare_metadata, translator_evidence
from mapping_import import build_from_export
from case_recovery import recover_case

root=tk.Tk(); root.title('SMI Recovery Lab v0.27 — integrated experimental recovery edition'); root.geometry('1120x880')
main=ttk.Frame(root,padding=16); main.pack(fill='both',expand=True)
ttk.Label(main,text='SMI Recovery Lab',font=('Segoe UI',22,'bold')).pack(anchor='w')
ttk.Label(main,text='Manual loaders • CP / remap research • Virtual image • Data Extractor').pack(anchor='w',pady=(0,12))
drivebar=ttk.Frame(main); drivebar.pack(fill='x',pady=(0,8))
ttk.Label(drivebar,text='Detected drives:').pack(side='left')
drive_choice=ttk.Combobox(drivebar,state='readonly',width=62); drive_choice.pack(side='left',padx=6,fill='x',expand=True)
method=ttk.Combobox(drivebar,state='readonly',values=['Auto','Native ATA','SAT-16','SAT-12'],width=13); method.set('Auto'); method.pack(side='left')
disks=[]
ttk.Label(main,text='Experimental loaders: existing v0.21 protocol and checks, expendable test SSDs only. Loader 2 is XT2-specific and DBG execution is not proven. Live CP / remap reading and native translator are unavailable. Logical imaging requires readable user LBAs.',foreground='#925b13',wraplength=980).pack(anchor='w',pady=(4,6))
buttons=ttk.LabelFrame(main,text='1 — Experimental device initialization',padding=8); buttons.pack(fill='x',pady=(0,6))
research=ttk.LabelFrame(main,text='2 — CP / remap / translator (export analysis only)',padding=8); research.pack(fill='x',pady=(0,6))
extract=ttk.LabelFrame(main,text='3 — Logical data extractor',padding=8); extract.pack(fill='x',pady=(0,6))
log_buttons=ttk.Frame(main); log_buttons.pack(fill='x',pady=(0,8))
status=tk.StringVar(value='Ready — scan and select an expendable test SSD, or open exported research files.'); ttk.Label(main,textvariable=status).pack(anchor='w')
tabs=ttk.Notebook(main); tabs.pack(fill='both',expand=True,pady=(6,0))
def text_tab(name,wrap='none'):
    frame=ttk.Frame(tabs); tabs.add(frame,text=name)
    text=tk.Text(frame,wrap=wrap,font=('Consolas',10),background='#ffffff',foreground='#26323c',padx=12,pady=10,state='disabled')
    sy=ttk.Scrollbar(frame,command=text.yview); sx=ttk.Scrollbar(frame,orient='horizontal',command=text.xview)
    text.configure(yscrollcommand=sy.set,xscrollcommand=sx.set); sy.pack(side='right',fill='y'); sx.pack(side='bottom',fill='x'); text.pack(fill='both',expand=True)
    return text
action_log=text_tab('Diagnostic Log'); hex_view=text_tab('Raw HEX'); raw_view=text_tab('JSON (latest result)')
for tag,color in [('OK','#087443'),('ERROR','#b91c1c'),('FAILED','#b91c1c'),('NOTE','#925b13'),('INFO','#315a83'),('header','#193e62')]:
    action_log.tag_configure(tag,foreground=color,font=('Consolas',10,'bold'))
def show_text(widget,value,append=False,highlight=False):
    widget.configure(state='normal')
    if not append:widget.delete('1.0','end')
    if highlight:
        for line in value.splitlines(keepends=True):
            tag=next((t for t in ('OK','ERROR','FAILED','NOTE','INFO') if line.startswith('['+t+']')),None)
            if tag is None and (line.startswith('===') or (line.startswith('[') and line[1:2].isdigit())):tag='header'
            if tag:widget.insert('end',line,tag)
            else:widget.insert('end',line)
    else:widget.insert('end',value)
    widget.configure(state='disabled')
    if append:widget.see('end')
    else:widget.see('1.0')
q=queue.Queue(); progress_q=queue.Queue(); jobs=[]; last=None; busy=False

def run(fn,*args,operation=None):
    global busy
    if busy:return
    operation=operation or fn.__name__.replace('_',' ').title()
    busy=True; status.set('Running: '+operation+' …'); [b.configure(state='disabled') for b in jobs]
    def work():
        try:q.put((True,fn(*args),operation))
        except Exception as e:q.put((False,str(e),operation))
    threading.Thread(target=work,daemon=True).start()

def poll():
    global busy,last,disks
    try:
        ok,value,operation=q.get_nowait(); busy=False; [b.configure(state='normal') for b in jobs]; last=value if ok else None
        if ok and isinstance(value,dict) and 'drives' in value:
            disks=value['drives']; drive_choice['values']=[f"PhysicalDrive{r['number']} | {r['bus']} | {r['model']} | {(r['capacity_bytes'] or 0)/1e9:.2f} GB"+(' [protected/unsupported]' if not r['probe_allowed'] else '') for r in disks]; drive_choice.set('')
        show_text(action_log,render_report(operation,value,ok),append=True,highlight=True)
        show_text(hex_view,render_hex(value) if ok else 'No response: operation failed.')
        show_text(raw_view,json.dumps(value,indent=2,ensure_ascii=False) if ok else 'No report: '+value)
        tabs.select(0)
        if ok and isinstance(value,dict) and value.get('manual_mpisp'):
            status.set(manual_upload_status(value))
        else:
            status.set('Complete — '+operation if ok and not (isinstance(value,dict) and value.get('operation_ok') is False) else 'Failed — see diagnostic log')
    except queue.Empty:pass
    try:
        while True:
            update=progress_q.get_nowait()
            if busy:status.set(update)
    except queue.Empty:pass
    root.after(100,poll)

def scan():
    global disks
    disks=[]; drive_choice.set(''); drive_choice['values']=[]
    run(scan_windows,operation="Scan drives")
def live():
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Scan drives and select a non-system test SSD first.');return
    disk=disks[i]
    if not disk['probe_allowed']:messagebox.showerror('Protected or unsupported','This disk cannot be actively probed.');return
    run(probe_selected,disk,method.get(),operation="Identify selected drive")
def native_flash():
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Scan drives and select a sacrificial USB SMI ROM SSD.');return
    disk=disks[i]
    if not disk['probe_allowed']:messagebox.showerror('Protected disk','Active probe blocked.');return
    if method.get() not in ('Auto','SAT-16'):messagebox.showerror('Transport','Experimental Flash ID requires SAT-16.');return
    if messagebox.askokcancel('Warning — experimental Flash ID',f"PhysicalDrive{disk['number']} — {disk['model']}\n\nROM Flash ID sends a write-direction vendor mailbox command. It may overwrite data or change firmware state. Not a write blocker. Use only expendable SSDs. Close other disk tools.",icon='warning',default='cancel'):
        run(live_flash,disk,CONFIRM,operation='Read Flash ID (experimental SMI ROM)')
def upload_mpisp():
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Scan and select a sacrificial USB SMI ROM SSD first.');return
    disk=disks[i]
    if not disk['probe_allowed'] or method.get() not in ('Auto','SAT-16'):messagebox.showerror('Protected / unsupported','Select USB SAT-16 donor only.');return
    p=filedialog.askopenfilename(filetypes=[('Loader BIN','*.bin'),('All files','*.*')])
    if not p:return
    if messagebox.askokcancel('Warning — experimental MPISP upload',f"PhysicalDrive{disk['number']} — {disk['model']}\nLoader: {p}\n\nFresh ROM mode required. Select a loader appropriate for the controller and NAND. Non-original loaders and SM2258XT are unverified. This sends write-direction transfers and executes firmware. May destroy data. Close all other disk tools. Use only expendable SSDs.",icon='warning',default='cancel'):
        run(live_upload,disk,p,CONFIRM_UPLOAD,operation='Upload manual MPISP (Lab)')
def read_mpisp_info(include_mpinfo=False):
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Scan and select the USB test SSD in MPISP mode.');return
    disk=disks[i]
    if not disk['probe_allowed'] or method.get() not in ('Auto','SAT-16'):messagebox.showerror('Protected / unsupported','Select USB SAT-16 donor only.');return
    if messagebox.askokcancel('Warning — experimental MPISP info',f"PhysicalDrive{disk['number']} — {disk['model']}\n\nMPISP diagnostics send write-direction mailbox requests. May alter NAND or destroy data. Expendable SSD only. Close other disk tools.",icon='warning',default='cancel'):
        run(live_info,disk,CONFIRM_INFO,include_mpinfo,operation='Read original firmware / MPINFO (Lab)' if include_mpinfo else 'Read MPISP information (Lab)')
def inspect_any_loader():
    p=filedialog.askopenfilename(title="Inspect any loader BIN (offline)",filetypes=[("Loader BIN","*.bin"),("All files","*.*")])
    if p:run(inspect_bin,p,operation="Inspect any loader BIN (offline)")
def upload_debug():
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Select the expendable USB XT2 SSD with Loader 1 running in MPISP mode.');return
    disk=disks[i]
    if not disk['probe_allowed'] or method.get() not in ('Auto','SAT-16'):messagebox.showerror('Protected / unsupported','Select USB SAT-16 donor only.');return
    loader=filedialog.askopenfilename(title='Choose Loader 2 — ROM Debug BIN',filetypes=[('Loader BIN','*.bin'),('All files','*.*')])
    if not loader:return
    if messagebox.askokcancel('Warning — experimental Loader 2',f"PhysicalDrive{disk['number']} — {disk['model']}\n\nLoader 1 must already be running. The program will verify the running MPISP session and attempt Loader 2 directly, without a separate parameter upload, reset or power cycle. Existing parameters may not be sufficient. The in-place protocol is experimental and may fail or cause the controller to reset itself. Different debug firmware revisions allowed. May destroy data. Expendable SSD only. No automatic retry. Close other disk tools.",icon='warning',default='cancel'):
        run(live_stage2,disk,loader,operation='Loader 2 — Direct ROM Debug (Lab)')
def inspect_loader2():
    i=drive_choice.current()
    if not 0<=i<len(disks):messagebox.showerror('Select drive','Select the same USB test SSD.');return
    disk=disks[i]
    if not disk['probe_allowed'] or method.get() not in ('Auto','SAT-16'):messagebox.showerror('Protected / unsupported','Select USB SAT-16 donor only.');return
    if messagebox.askokcancel('Inspect Loader 2 state','Only IDENTIFY and one vendor data-in handshake read will be sent. No upload, reset or execution. Vendor reads may affect controller state; use expendable SSD only.',icon='warning',default='cancel'):
        run(live_inspect_state,disk,operation='Inspect Loader 2 State (Lab)')
def import_logs():
    paths=filedialog.askopenfilenames(title='Import external recovery logs',filetypes=[('Text logs','*.txt *.log'),('All files','*.*')])
    if paths:run(import_evidence,paths,operation='Import external recovery logs')
def exports():
    paths=filedialog.askopenfilenames(title='Select exported SA / CP / ISP resources',filetypes=[('All files','*.*')])
    if paths:run(inventory_exports,paths,operation='Inventory exported resources')
def sample_dump():
    p=filedialog.askopenfilename(title='Select an exported NAND or SA dump file')
    if not p:return
    page=simpledialog.askinteger('Record geometry','Data bytes per page (from your export settings):',initialvalue=16384,minvalue=512,maxvalue=65536)
    if page is None:return
    spare=simpledialog.askinteger('Record geometry','Spare bytes per record (0 for data only):',initialvalue=0,minvalue=0,maxvalue=65536)
    if spare is None:return
    ppb=simpledialog.askinteger('Record geometry','Pages per block (0 if unknown):',initialvalue=0,minvalue=0,maxvalue=100000)
    if ppb is None:return
    run(inspect_dump,p,page,spare,ppb,128,operation='Sample exported dump')
def translator_job(build=False):
    p=filedialog.askopenfilename(title='Select decoded LBA mapping CSV',filetypes=[('CSV mapping','*.csv')])
    if not p:return
    sector=simpledialog.askinteger('Logical geometry','Logical sector size (512 or 4096):',initialvalue=512,minvalue=512,maxvalue=4096)
    if sector is None:return
    if sector not in (512,4096):messagebox.showerror('Invalid geometry','Choose 512 or 4096.');return
    total=simpledialog.askinteger('Logical geometry','Original logical sector count (not NAND physical capacity):',minvalue=1)
    if total is None:return
    out=None
    if build:
        if not messagebox.askokcancel('Offline image','Only decoded mappings are supported. Unmapped sectors will be zero placeholders, recorded in a separate coverage CSV. Overlaps abort. Output may occupy the full logical capacity. Continue?'):return
        out=filedialog.asksaveasfilename(title='Create a new logical image',defaultextension='.img',filetypes=[('Raw image','*.img')])
        if not out:return
    run(reconstruct,p,sector,total,out,progress_q.put,operation='Rebuild translator image' if build else 'Validate translator map')
def image_live():
    i=drive_choice.current()
    if not 0<=i<len(disks) or not disks[i]['probe_allowed']:
        messagebox.showerror('Select drive','Select an unprotected SSD first.');return
    d=disks[i]; size=d.get('capacity_bytes')
    if not isinstance(size,int) or size<4096:
        messagebox.showerror('Capacity unavailable','Windows must expose a readable logical user area.');return
    if not messagebox.askokcancel('Logical acquisition', 'Use only after user-area access is established externally. ROM/MPISP placeholder capacity is not the original capacity. No vendor commands or automatic resets. Destination must be another physical disk. Continue?'):return
    n=simpledialog.askinteger('Acquisition length','Bytes to acquire (4096-byte alignment; confirm original capacity):',initialvalue=size//4096*4096,minvalue=4096,maxvalue=size)
    if n is None:return
    if n%4096:messagebox.showerror('Alignment','Choose a multiple of 4096 bytes.');return
    skip=messagebox.askyesno('Read-error policy','Skip unreadable 1 MiB ranges with zero placeholders? No = stop at first error. Stops after 8 consecutive failures in skip mode. No retries.')
    out=filedialog.asksaveasfilename(title='New image on another disk',defaultextension='.img',filetypes=[('Raw image','*.img')])
    if out:run(image_disk,d,out,n,skip,progress_q.put,operation='Acquire logical SSD image')
def image_copy():
    p=filedialog.askopenfilename(title='Select existing logical image')
    if not p:return
    out=filedialog.asksaveasfilename(title='New image copy',defaultextension='.img')
    if out:run(copy_image,p,out,progress_q.put,operation='Copy and hash image')
def partition_scan():
    p=filedialog.askopenfilename(title='Select logical disk image')
    if not p:return
    s=simpledialog.askinteger('Sector size','Logical sector bytes (512 or 4096):',initialvalue=512,minvalue=512,maxvalue=4096)
    if s is not None:run(inspect_image,p,s,operation='Inspect logical partitions')
def extract_job(kind):
    p=filedialog.askopenfilename(title='Select logical disk image (not raw scrambled NAND)')
    if not p:return
    if kind!='carve':
        offset=simpledialog.askinteger('Volume start','Partition byte offset from Inspect Logical Partitions (0 for volume image):',initialvalue=0,minvalue=0)
        if offset is None:return
    parent=filedialog.askdirectory(title='Select healthy destination parent directory')
    if not parent:return
    from pathlib import Path
    from datetime import datetime
    out=str(Path(parent)/('Recovered_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f')))
    if kind=='carve':run(carve,p,out,32*1024*1024,progress_q.put,operation='Carve contiguous file candidates')
    else:run(extract_fat if kind=='fat' else extract_tsk,p,offset,out,progress_q.put,operation='Extract allocated files ('+kind.upper()+')')

def evidence_job():
    paths=filedialog.askopenfilenames(title="Select recovery logs",filetypes=[("Logs","*.txt *.log"),("All files","*.*")])
    if paths:run(translator_evidence,paths,operation="Translator stage evidence")

def metadata_job(compare=False):
    p=filedialog.askopenfilename(title='Select exported SA / CP binary (regular file)')
    if not p:return
    q=None
    if compare:
        q=filedialog.askopenfilename(title='Select second metadata copy')
        if not q:return
    n=simpledialog.askinteger('Record geometry','Record bytes (hypothesis or documented export layout):',initialvalue=512,minvalue=1,maxvalue=65536)
    if n is None:return
    if compare:
        run(compare_metadata,p,q,n,operation='Compare metadata copies')
    else:
        offset=simpledialog.askinteger('Start offset','Start byte offset:',initialvalue=0,minvalue=0)
        if offset is not None:run(inspect_metadata,p,n,offset,operation='Inspect SA / CP binary')

def documented_import(build=True):
    profile=filedialog.askopenfilename(title='Select documented export layout JSON (not a native SMI decoder)',filetypes=[('JSON profile','*.json')])
    if not profile:return
    metadata=filedialog.askopenfilename(title='Select exported mapping metadata binary')
    if not metadata:return
    data=filedialog.askopenfilename(title='Select decoded NAND data export')
    if not data:return
    output=None
    if build:
        if not messagebox.askokcancel('Documented offline mapping','Use only a verified record layout and decoded data. Missing sectors are zero placeholders. This is not native SMI translator reconstruction. Continue?'):return
        output=filedialog.asksaveasfilename(title='New logical image',defaultextension='.img')
        if not output:return
    run(build_from_export,metadata,data,profile,output,progress_q.put,operation='Import documented binary mapping')

def case_job():
    p=filedialog.askopenfilename(title='Select logical image (not raw NAND)')
    if not p:return
    s=simpledialog.askinteger('Logical geometry','Logical sector size (512 or 4096):',initialvalue=512,minvalue=512,maxvalue=4096)
    if s is None:return
    if s not in (512,4096):messagebox.showerror('Invalid geometry','Choose 512 or 4096.');return
    parent=filedialog.askdirectory(title='Select healthy destination parent')
    if not parent:return
    from pathlib import Path
    from datetime import datetime
    out=Path(parent)/('Case_'+datetime.now().strftime('%Y%m%d_%H%M%S_%f'))
    do_carve=messagebox.askyesno('Optional carving','Also scan for contiguous JPEG, PNG and PDF candidates?')
    run(recover_case,p,out,s,do_carve,progress_q.put,operation='Recover logical image case')

def nand_search():
    n=simpledialog.askstring("NAND ID", "Enter six-byte NAND ID (hex):")
    if n:run(find_nand,n)
def save():
    if last is None:return
    p=filedialog.asksaveasfilename(defaultextension='.json',filetypes=[('JSON','*.json')]);
    if p:
        try:
            with open(p,'x',encoding='utf8') as f:json.dump(last,f,indent=2)
        except FileExistsError:messagebox.showerror('Choose new filename','Existing files are never overwritten.')
def save_log():
    value=action_log.get('1.0','end-1c')
    if not value.strip():return
    p=filedialog.asksaveasfilename(defaultextension='.txt',filetypes=[('Text log','*.txt')])
    if p:
        try:
            with open(p,'x',encoding='utf8') as f:f.write(value)
        except OSError as e:messagebox.showerror('Save log failed',str(e))
def clear_log():
    if messagebox.askyesno('Clear log','Clear displayed session history? Latest JSON and HEX remain available.'):
        show_text(action_log,'')
def operation_group(parent, actions):
    for i,(label,fn) in enumerate(actions):
        b=ttk.Button(parent,text=label,command=fn)
        b.grid(row=i//3,column=i%3,padx=4,pady=3,sticky='ew'); jobs.append(b)
    for col in range(3):parent.columnconfigure(col,weight=1)
operation_group(buttons,[('Scan Drives',scan),('Identify Selected Drive',live),('Read Flash ID (Lab)',native_flash),('Loader 1 — Upload MPISP',upload_mpisp),('Loader 2 — Upload ROM Debug (XT2 Lab)',upload_debug),('Inspect Loader 2 State',inspect_loader2),('Read MPISP Info (Lab)',read_mpisp_info),('Read Original Firmware (Lab)',lambda:read_mpisp_info(True)),('Inspect Any Loader BIN (Offline)',inspect_any_loader)])
operation_group(research,[('Import Recovery Logs',import_logs),('Inventory SA / CP / ISP Exports',exports),('CP / Remap / Translator Log Evidence',evidence_job),('Inspect SA / CP Binary',lambda:metadata_job(False)),('Compare Metadata Copies',lambda:metadata_job(True)),('Sample Exported Dump',sample_dump),('NAND ID Search',nand_search),('Import Documented Binary Map',lambda:documented_import(False)),('Build From Documented Binary Map',documented_import),('Validate Decoded Map',lambda:translator_job(False)),('Build Image From Decoded Map',lambda:translator_job(True))])
operation_group(extract,[('Acquire Logical SSD Image',image_live),('Recover Logical Image Case',case_job),('Copy and Hash Image',image_copy),('Inspect Logical Partitions',partition_scan),('Extract FAT Files',lambda:extract_job('fat')),('Extract NTFS / TSK Files',lambda:extract_job('tsk')),('Carve JPEG / PNG / PDF',lambda:extract_job('carve'))])
for label,fn in [('Save Text Log',save_log),('Save JSON Report',save),('Clear Log',clear_log)]:
    b=ttk.Button(log_buttons,text=label,command=fn); b.pack(side='left',padx=(0,8)); jobs.append(b)
root.after(100,poll); root.mainloop()
