// KOF'98 UM FE (Steam, 64bit) NEOGEO mode training overlay - prototype 2
// Build: build.ps1  (uses the C# 5 compiler shipped with .NET Framework)
// All addresses are RVAs from the module base of KingOfFighters98UM_x64.exe (build 8170224).
//
// Input injection: the game's per-frame input routines read a raw pad byte with
//   movzx r8d, byte ptr [rip+disp]      (P1: RVA 0xD2FAB, P2: RVA 0xD1C52, both -> scratch global 0x779928)
// right after polling it, and derive "current / pressed / repeat" from it. We retarget that disp32 (in memory only)
// to a byte we own, so the game itself consumes our value exactly once per frame.
// The original displacement is restored when no override is needed and on exit.
using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Text;
using System.IO;
using System.Runtime.InteropServices;
using System.Threading;
using System.Windows.Forms;

static class Addr {
    public const int P1 = 0x19EB280;          // player structs, 0x200 bytes each
    public const int P2 = 0x19EB480;
    public const int ObjPool = 0x19E1080;     // effect/projectile objects, 0x200 bytes each
    public const int ObjCount = 81;           // up to (but not including) P1
    public const int ObjSize = 0x200;
    public const int P1Input = 0x19F1E98;     // current input byte (U01 D02 L04 R08 A10 B20 C40 D80)
    public const int P2Input = 0x19F1EB0;
    public const int P2Raw = 0x19F3F36;       // the raw pad byte the P2 routine consumed this frame (it keeps it as "previous")
    public const int PadTemp = 0x779928;      // scratch global that receives the freshly polled pad byte
    public const int PadMerged = 0x5527EC;    // framework-side pad state, all pads merged (U01 D02 L04 R08 A10 B20 C80 D40)
    public const int P1ReadInstr = 0xD2FAB;   // 44 0F B6 05 disp32 : movzx r8d, byte ptr [PadTemp]
    public const int P2ReadInstr = 0xD1C52;
    public const int P2LoadInstr = 0xD1C40;   // 88 05 disp32 : mov [PadTemp], al  (2P's pad byte)
    public const int JunkByte = 0x1AADF10;    // unused padding: sink for a store we want to discard
    public const int P1PrevReadInstr = 0xD2FB3; // 0F B6 0D disp32 : movzx ecx, [P1Prev]
    public const int P1Prev = 0x19F0D4C;      // 1P pad byte of the previous frame
    public const int P1Capture = 0x19F3F2A;   // the P1 routine copies its "previous" byte here every frame
    public const int OverrideByte = 0x1AADF00; // unused zero padding at the end of .data: our injected input
    public const int ZeroByte = 0x1AADF08;     // stays 0: "no input"
    public const int FrameCounter = 0x19F3F5C; // 16bit, +1 per frame
    public const int Timer = 0x19F1128;        // round timer, BCD seconds
    // offsets inside an object
    public const int ScreenX = 0x24, PosY = 0x26, Facing = 0x38, Status = 0x7C;
    public const int Health = 0x138, HitsTaken = 0x1B0, PushBox = 0xA4;
    public const byte MaxHealth = 0x67;
}

static class Mem {
    [DllImport("kernel32.dll", SetLastError = true)] static extern IntPtr OpenProcess(uint access, bool inherit, int pid);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool ReadProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr read);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool WriteProcessMemory(IntPtr h, IntPtr addr, byte[] buf, IntPtr size, out IntPtr written);
    [DllImport("kernel32.dll", SetLastError = true)] static extern bool VirtualProtectEx(IntPtr h, IntPtr addr, IntPtr size, uint prot, out uint oldProt);
    [DllImport("kernel32.dll")] static extern bool FlushInstructionCache(IntPtr h, IntPtr addr, IntPtr size);
    [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtSuspendProcess(IntPtr h);
    [DllImport("ntdll.dll")] static extern int NtResumeProcess(IntPtr h);

    static IntPtr handle = IntPtr.Zero;
    static long baseAddr;
    public static Process Game;

    public static bool Attach() {
        foreach (Process p in Process.GetProcessesByName("KingOfFighters98UM_x64")) {
            // VM_READ | VM_WRITE | VM_OPERATION | QUERY_INFORMATION | SUSPEND_RESUME
            IntPtr h = OpenProcess(0x0C38, false, p.Id);
            if (h == IntPtr.Zero) continue;
            handle = h; Game = p; baseAddr = p.MainModule.BaseAddress.ToInt64();
            return true;
        }
        return false;
    }
    public static bool Alive { get { return handle != IntPtr.Zero && Game != null && !Game.HasExited; } }
    public static void Detach() { if (handle != IntPtr.Zero) CloseHandle(handle); handle = IntPtr.Zero; }

    public static bool Read(int rva, byte[] buf, int len) {
        IntPtr rd;
        return ReadProcessMemory(handle, new IntPtr(baseAddr + rva), buf, new IntPtr(len), out rd) && rd.ToInt64() == len;
    }
    [ThreadStatic] static byte[] tmp;
    public static byte U8(int rva) { if (tmp == null) tmp = new byte[8]; return Read(rva, tmp, 1) ? tmp[0] : (byte)0; }
    public static ushort U16(int rva) { if (tmp == null) tmp = new byte[8]; return Read(rva, tmp, 2) ? BitConverter.ToUInt16(tmp, 0) : (ushort)0; }
    [ThreadStatic] static byte[] one;
    public static void W8(int rva, byte v) {
        if (one == null) one = new byte[1];
        one[0] = v; IntPtr wr;
        WriteProcessMemory(handle, new IntPtr(baseAddr + rva), one, new IntPtr(1), out wr);
    }
    // Rewrites 4 bytes of code while the game is suspended, so it can never execute a half-written instruction.
    public static bool PatchCode(int rva, byte[] four) {
        IntPtr addr = new IntPtr(baseAddr + rva); IntPtr wr; uint old, dummy; bool ok = false;
        NtSuspendProcess(handle);
        try {
            if (VirtualProtectEx(handle, addr, new IntPtr(4), 0x40, out old)) {   // PAGE_EXECUTE_READWRITE
                ok = WriteProcessMemory(handle, addr, four, new IntPtr(4), out wr);
                VirtualProtectEx(handle, addr, new IntPtr(4), old, out dummy);
                FlushInstructionCache(handle, addr, new IntPtr(4));
            }
        } finally { NtResumeProcess(handle); }
        return ok;
    }
}

// Retargets where the game's input routines read the raw pad byte from.
static class InputSource {
    // Patch sites. Each is an instruction with a RIP-relative disp32 that normally points at PadTemp.
    //   0: P1 routine reads this frame's pad byte      44 0F B6 05 disp   movzx r8d, [PadTemp]
    //   1: P2 routine reads this frame's pad byte      44 0F B6 05 disp   movzx r8d, [PadTemp]
    //   2: P2 routine first copies 2P's pad byte in    88 05 disp         mov [PadTemp], al
    //      (the P1 routine falls straight through into the P2 routine, so with this store sent
    //       elsewhere PadTemp still holds 1P's pad byte when the P2 routine reads it)
    //   3: P1 routine reads last frame's pad byte     0F B6 0D disp      movzx ecx, [P1Prev]
    //      The routine copies that "previous" byte to P1Capture. While recording we feed it the
    //      fresh pad byte instead (and feed zero as the new byte), so 1P does nothing and
    //      1P's real pad byte lands in P1Capture, which the P2 routine then reads.
    public const int P1Read = 0, P2Read = 1, P2Load = 2, P1PrevRead = 3;
    static readonly int[] instr = { Addr.P1ReadInstr, Addr.P2ReadInstr, Addr.P2LoadInstr, Addr.P1PrevReadInstr };
    static readonly byte[][] opcode = { new byte[] { 0x44, 0x0F, 0xB6, 0x05 }, new byte[] { 0x44, 0x0F, 0xB6, 0x05 }, new byte[] { 0x88, 0x05 }, new byte[] { 0x0F, 0xB6, 0x0D } };
    static readonly int[] original = { Addr.PadTemp, Addr.PadTemp, Addr.PadTemp, Addr.P1Prev };
    static readonly int[] current = { Addr.PadTemp, Addr.PadTemp, Addr.PadTemp, Addr.P1Prev };
    public static bool Supported;

    static int ReadTarget(int site) {
        int n = opcode[site].Length; byte[] b = new byte[n + 4];
        if (!Mem.Read(instr[site], b, n + 4)) return -1;
        for (int i = 0; i < n; i++) if (b[i] != opcode[site][i]) return -1;   // not the instruction we expect: unknown game build
        return instr[site] + n + 4 + BitConverter.ToInt32(b, n);
    }
    public static bool Init() {
        Supported = false;
        for (int s = 0; s < instr.Length; s++) {
            int t = ReadTarget(s);
            // accept the pristine target, or one of ours left behind by an earlier run of this tool
            if (t != original[s] && t != Addr.PadTemp && t != Addr.OverrideByte && t != Addr.ZeroByte && t != Addr.JunkByte && t != Addr.P1Capture) return false;
            current[s] = t;
        }
        Supported = true;
        Mem.W8(Addr.OverrideByte, 0); Mem.W8(Addr.ZeroByte, 0);
        return true;
    }
    public static void Set(int site, int targetRva) {
        if (!Supported || current[site] == targetRva) return;
        int n = opcode[site].Length;
        int disp = targetRva - (instr[site] + n + 4);
        if (Mem.PatchCode(instr[site] + n, BitConverter.GetBytes(disp))) current[site] = targetRva;
    }
    public static void Restore() {
        if (!Supported || !Mem.Alive) return;
        for (int s = 0; s < instr.Length; s++) Set(s, original[s]);
    }
}

// Shared state between the UI thread and the input worker thread.
static class State {
    public static volatile bool Running = true;
    public static volatile bool InFight;
    public static volatile bool ShowBoxes = true;
    public static volatile bool RefillHealth = true;
    public static volatile bool FreezeTimer = true;
    public static volatile int Stance;             // 0 none, 1 crouch, 2 stand guard, 3 crouch guard, 4 jump
    public static volatile bool Recording;
    public static volatile bool Playing;
    public static volatile bool Loop;
    public static volatile int PlayIndex;
    public static readonly object RecLock = new object();
    public static List<byte> RecInput = new List<byte>();
    public static List<byte> RecFacing = new List<byte>();
    public static readonly string[] StanceNames = { "OFF", "CROUCH", "GUARD", "CROUCH GUARD", "JUMP" };
}

// Once per game frame: records the 2P input, or feeds the next recorded / dummy input.
static class InputWorker {
    [DllImport("winmm.dll")] static extern uint timeBeginPeriod(uint ms);
    [DllImport("winmm.dll")] static extern uint timeEndPeriod(uint ms);

    static byte SwapLR(byte v) {
        int lr = v & 0x0C;
        if (lr == 0x04) return (byte)((v & ~0x0C) | 0x08);
        if (lr == 0x08) return (byte)((v & ~0x0C) | 0x04);
        return v;
    }
    // Guard stances hold "back" only while the opponent threatens (so the dummy doesn't walk away).
    static byte StanceInput(int stance, byte facing, bool threat) {
        byte back = facing == 1 ? (byte)0x04 : (byte)0x08;   // facing 1 = looking right, so back = left
        switch (stance) {
            case 1: return 0x02;
            case 2: return threat ? back : (byte)0;
            case 3: return threat ? (byte)(back | 0x02) : (byte)0x02;
            case 4: return 0x01;
            default: return 0;
        }
    }

    // True while an object shows an active attack box or a "guard" box (the box that makes
    // the opponent enter guard when holding back; it appears from the start of an attack).
    static bool Threatens(byte[] b, int o) {
        int status = b[o + Addr.Status];
        int[] offs = { 0x9F, 0x9A, 0x95, 0x90 }; int[] bits = { 3, 2, 1, 0 };
        for (int i = 0; i < 4; i++) {
            if ((status & (1 << bits[i])) == 0) continue;
            int a = o + offs[i], id = b[a];
            if (b[a + 3] == 0 && b[a + 4] == 0) continue;
            if (id >= 10 && id <= 57) return true;   // 10,11,56,57 = guard boxes, 12..55 = attack boxes
        }
        return false;
    }
    static readonly byte[] p1Buf = new byte[0x200];
    static readonly byte[] poolBuf = new byte[Addr.ObjCount * Addr.ObjSize];
    static bool OpponentThreat() {
        if (Mem.Read(Addr.P1, p1Buf, 0x200) && Threatens(p1Buf, 0)) return true;
        if (!Mem.Read(Addr.ObjPool, poolBuf, poolBuf.Length)) return false;
        for (int i = 0; i < Addr.ObjCount; i++) {
            int o = i * Addr.ObjSize;
            if (BitConverter.ToUInt32(poolBuf, o) != 0 && poolBuf[o + Addr.Status] != 0 && Threatens(poolBuf, o)) return true;
        }
        return false;
    }

    // The framework's merged pad byte uses U01 D02 L04 R08 A10 B20 C80 D40; the game wants C40 D80.
    static byte MergedPadToGame(byte v) {
        return (byte)((v & 0x3F) | ((v & 0x80) != 0 ? 0x40 : 0) | ((v & 0x40) != 0 ? 0x80 : 0));
    }
    public static void Run() {
        timeBeginPeriod(1);
        try { Loop(); } finally { InputSource.Restore(); timeEndPeriod(1); }
    }
    static int guardFrames;
    static void Loop() {
        ushort lastFrame = 0;
        while (State.Running) {
            if (!Mem.Alive) { Thread.Sleep(50); continue; }
            if (!State.InFight) {   // menus, intros, win poses: hand the pads back
                State.Playing = false; State.Recording = false;
                InputSource.Restore(); Thread.Sleep(20); continue;
            }
            bool rec = State.Recording, play = State.Playing; int stance = State.Stance;

            // who drives what
            if (rec) {   // 1P pad moves 2P, 1P stands still
                InputSource.Set(InputSource.P2Load, Addr.PadTemp);
                InputSource.Set(InputSource.P1PrevRead, Addr.PadTemp);   // "previous" := the fresh 1P pad byte -> copied to P1Capture
                InputSource.Set(InputSource.P1Read, Addr.ZeroByte);      // "new" := nothing pressed
                InputSource.Set(InputSource.P2Read, Addr.P1Capture);     // 2P consumes 1P's pad byte
            } else if (play || stance != 0) {
                InputSource.Set(InputSource.P1Read, Addr.PadTemp);
                InputSource.Set(InputSource.P1PrevRead, Addr.P1Prev);
                InputSource.Set(InputSource.P2Load, Addr.PadTemp);
                InputSource.Set(InputSource.P2Read, Addr.OverrideByte);
            } else InputSource.Restore();

            ushort frame = Mem.U16(Addr.FrameCounter);
            if (frame != lastFrame) {
                lastFrame = frame;
                byte facing = Mem.U8(Addr.P2 + Addr.Facing);
                if (rec) {
                    lock (State.RecLock) {
                        if (State.RecInput.Count < 60 * 60) {   // cap at 60 seconds
                            State.RecInput.Add(Mem.U8(Addr.P2Raw));   // the raw byte, so replaying it reproduces the same presses
                            State.RecFacing.Add(facing);
                        } else State.Recording = false;
                    }
                } else if (play) {
                    byte v = 0;
                    lock (State.RecLock) {
                        int i = State.PlayIndex;
                        if (i < State.RecInput.Count) {
                            v = State.RecInput[i];
                            if (State.RecFacing[i] != facing) v = SwapLR(v);   // auto-turn
                            State.PlayIndex = i + 1;
                        } else if (State.Loop && State.RecInput.Count > 0) State.PlayIndex = 0;
                        else State.Playing = false;
                    }
                    Mem.W8(Addr.OverrideByte, v);
                } else if (stance != 0) {
                    // Guard: react to 1P pressing a button (so "back" is already held when the attack
                    // starts) as well as to visible attack/guard boxes, and keep holding for a while
                    // afterwards. Holding steadily avoids back-neutral-back, which the game reads as a backstep.
                    if (stance == 2 || stance == 3) {
                        if ((Mem.U8(Addr.P1Input) & 0xF0) != 0 || OpponentThreat()) guardFrames = 40;
                        else if (guardFrames > 0) guardFrames--;
                    } else guardFrames = 0;
                    Mem.W8(Addr.OverrideByte, StanceInput(stance, facing, guardFrames > 0));
                }
            }
            if (rec || play) Thread.SpinWait(2000); else Thread.Sleep(1);   // tight polling only while frame accuracy matters
        }
    }
}

class Overlay : Form {
    [DllImport("user32.dll")] static extern bool GetClientRect(IntPtr hwnd, out RECT r);
    [DllImport("user32.dll")] static extern bool ClientToScreen(IntPtr hwnd, ref POINT p);
    [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
    [DllImport("user32.dll")] static extern short GetAsyncKeyState(int vk);
    [DllImport("user32.dll")] static extern bool SetProcessDPIAware();
    [StructLayout(LayoutKind.Sequential)] struct RECT { public int L, T, R, B; }
    [StructLayout(LayoutKind.Sequential)] struct POINT { public int X, Y; }

    static readonly Color Key = Color.FromArgb(1, 1, 1);
    readonly System.Windows.Forms.Timer timer = new System.Windows.Forms.Timer();
    readonly byte[] pool = new byte[Addr.ObjCount * Addr.ObjSize];
    readonly byte[] p1 = new byte[0x200], p2 = new byte[0x200];
    readonly Dictionary<int, bool> keyDown = new Dictionary<int, bool>();
    readonly int[] idleFrames = new int[2];
    readonly Font font = new Font("Consolas", 11f, FontStyle.Bold);
    readonly string cfgPath = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "overlay.cfg");

    // where the 320x224 game picture sits inside the game window's client area
    float offX, offY, scaleX, scaleY; bool layoutLoaded;
    string message = ""; int messageFrames;
    int lastCw, lastCh; bool gameFocused;

    public Overlay() {
        FormBorderStyle = FormBorderStyle.None; ShowInTaskbar = false; TopMost = true;
        StartPosition = FormStartPosition.Manual; BackColor = Key; TransparencyKey = Key;
        DoubleBuffered = true;
        timer.Interval = 16; timer.Tick += delegate { Tick(); }; timer.Start();
        if (!InputSource.Supported) Say("INPUT HOOK UNAVAILABLE (unknown game build): dummy/rec disabled");
    }
    protected override CreateParams CreateParams {
        get {   // layered + click-through + no activation + hidden from alt-tab
            CreateParams cp = base.CreateParams;
            cp.ExStyle |= 0x80000 | 0x20 | 0x08000000 | 0x80;
            return cp;
        }
    }
    protected override bool ShowWithoutActivation { get { return true; } }

    bool Pressed(Keys k) {
        bool down = (GetAsyncKeyState((int)k) & 0x8000) != 0;
        bool was; keyDown.TryGetValue((int)k, out was);
        keyDown[(int)k] = down;
        return down && !was;
    }
    bool Held(Keys k) { return (GetAsyncKeyState((int)k) & 0x8000) != 0; }
    void Say(string s) { message = s; messageFrames = 180; }

    void LoadLayout(int cw, int ch) {
        scaleY = ch / 224f; scaleX = scaleY; offX = (cw - 320 * scaleX) / 2f; offY = 0;
        try {
            if (File.Exists(cfgPath)) {
                string[] t = File.ReadAllText(cfgPath).Split(',');
                if (t.Length == 6 && int.Parse(t[0]) == cw && int.Parse(t[1]) == ch) {
                    offX = float.Parse(t[2]); offY = float.Parse(t[3]); scaleX = float.Parse(t[4]); scaleY = float.Parse(t[5]);
                }
            }
        } catch { }
        layoutLoaded = true;
    }
    void SaveLayout(int cw, int ch) {
        try { File.WriteAllText(cfgPath, string.Join(",", new string[] { cw.ToString(), ch.ToString(), offX.ToString("R"), offY.ToString("R"), scaleX.ToString("R"), scaleY.ToString("R") })); } catch { }
    }

    void Tick() {
        if (!Mem.Alive) { State.Running = false; Close(); return; }
        IntPtr hwnd = Mem.Game.MainWindowHandle;
        RECT rc; POINT pt = new POINT();
        if (hwnd == IntPtr.Zero || !GetClientRect(hwnd, out rc)) return;
        ClientToScreen(hwnd, ref pt);
        int cw = rc.R - rc.L, ch = rc.B - rc.T;
        if (cw <= 0 || ch <= 0) return;
        if (!layoutLoaded || cw != lastCw || ch != lastCh) { LoadLayout(cw, ch); lastCw = cw; lastCh = ch; }
        Bounds = new Rectangle(pt.X, pt.Y, cw, ch);

        bool ok = Mem.Read(Addr.P1, p1, 0x200) && Mem.Read(Addr.P2, p2, 0x200) && Mem.Read(Addr.ObjPool, pool, pool.Length);
        byte push1 = p1[Addr.PushBox], push2 = p2[Addr.PushBox];
        State.InFight = ok && push1 != 0xFF && push2 != 0xFF && push1 != 0 && push2 != 0;

        gameFocused = GetForegroundWindow() == hwnd;
        if (gameFocused) HandleKeys(cw, ch);
        if (State.InFight) {
            if (State.RefillHealth) Refill();
            if (State.FreezeTimer && Mem.U8(Addr.Timer) < 0x60) Mem.W8(Addr.Timer, 0x60);
        }
        if (messageFrames > 0) messageFrames--;
        Invalidate();
    }

    void HandleKeys(int cw, int ch) {
        if (Pressed(Keys.F1)) { State.ShowBoxes = !State.ShowBoxes; Say("HITBOX " + (State.ShowBoxes ? "ON" : "OFF")); }
        if (Pressed(Keys.F2)) { State.RefillHealth = !State.RefillHealth; Say("HP REFILL " + (State.RefillHealth ? "ON" : "OFF")); }
        if (Pressed(Keys.F3)) { State.Stance = (State.Stance + 1) % State.StanceNames.Length; Say("DUMMY " + State.StanceNames[State.Stance]); }
        if (Pressed(Keys.F4)) { State.FreezeTimer = !State.FreezeTimer; Say("INFINITE TIME " + (State.FreezeTimer ? "ON" : "OFF")); }
        if (Pressed(Keys.F5) && InputSource.Supported) {
            if (!State.Recording) {
                State.Playing = false;
                lock (State.RecLock) { State.RecInput.Clear(); State.RecFacing.Clear(); }
                State.Recording = true; Say("REC: your pad now controls 2P (1P stands still)");
            } else { State.Recording = false; TrimRecording(); Say("REC STOP " + State.RecInput.Count + "f"); }
        }
        if (Pressed(Keys.F6) && InputSource.Supported) {
            if (State.Playing) { State.Playing = false; Say("PLAY STOP"); }
            else if (State.RecInput.Count > 0) {
                if (State.Recording) { State.Recording = false; TrimRecording(); }
                State.PlayIndex = 0; State.Playing = true; Say("PLAY");
            } else Say("NOTHING RECORDED");
        }
        if (Pressed(Keys.F7)) { State.Loop = !State.Loop; Say("LOOP " + (State.Loop ? "ON" : "OFF")); }
        if (Pressed(Keys.F8)) { State.Running = false; Close(); return; }

        if (Held(Keys.ControlKey)) {   // layout adjustment
            bool changed = false; float step = Held(Keys.ShiftKey) ? 8f : 1f;
            if (Held(Keys.Left)) { offX -= step; changed = true; }
            if (Held(Keys.Right)) { offX += step; changed = true; }
            if (Held(Keys.Up)) { offY -= step; changed = true; }
            if (Held(Keys.Down)) { offY += step; changed = true; }
            if (Held(Keys.PageUp)) { scaleX *= 1.002f; scaleY *= 1.002f; changed = true; }
            if (Held(Keys.PageDown)) { scaleX /= 1.002f; scaleY /= 1.002f; changed = true; }
            if (Held(Keys.Home)) { scaleX *= 1.002f; changed = true; }
            if (Held(Keys.End)) { scaleX /= 1.002f; changed = true; }
            if (Pressed(Keys.D0)) { try { File.Delete(cfgPath); } catch { } LoadLayout(cw, ch); Say("LAYOUT RESET"); }
            else if (changed) { SaveLayout(cw, ch); messageFrames = 0; }
        }
    }

    // drop the silent lead-in and tail of a recording
    void TrimRecording() {
        lock (State.RecLock) {
            int first = State.RecInput.FindIndex(delegate(byte b) { return b != 0; });
            if (first < 0) { State.RecInput.Clear(); State.RecFacing.Clear(); return; }
            int last = State.RecInput.FindLastIndex(delegate(byte b) { return b != 0; });
            int len = last - first + 2; if (first + len > State.RecInput.Count) len = State.RecInput.Count - first;
            State.RecInput = State.RecInput.GetRange(first, len);
            State.RecFacing = State.RecFacing.GetRange(first, len);
        }
    }

    // refill once a player has been out of a combo for a second
    void Refill() {
        byte[][] ps = { p1, p2 }; int[] bases = { Addr.P1, Addr.P2 };
        for (int i = 0; i < 2; i++) {
            byte hp = ps[i][Addr.Health];
            if (hp >= Addr.MaxHealth || ps[i][Addr.HitsTaken] != 0) { idleFrames[i] = 0; continue; }
            if (++idleFrames[i] >= 60) { Mem.W8(bases[i] + Addr.Health, Addr.MaxHealth); idleFrames[i] = 0; }
        }
    }

    // ---- drawing -------------------------------------------------------------
    enum BoxKind { Vuln, Attack, Guard, ProjVuln, ProjAttack, Push }
    static BoxKind? KindOf(int id, bool projectile) {   // kof98 box id table from the FBNeo hitbox script
        if (id >= 1 && id <= 9) return BoxKind.Vuln;
        if (id == 10 || id == 11 || id == 56 || id == 57) return BoxKind.Guard;
        if (id >= 12 && id <= 55) return projectile ? BoxKind.ProjAttack : BoxKind.Attack;
        if (id >= 58 && id <= 63) return BoxKind.ProjVuln;
        return null;
    }
    static Color ColorOf(BoxKind k) {
        switch (k) {
            case BoxKind.Vuln: return Color.FromArgb(119, 119, 255);
            case BoxKind.Attack: return Color.FromArgb(255, 0, 0);
            case BoxKind.Guard: return Color.FromArgb(204, 204, 255);
            case BoxKind.ProjVuln: return Color.FromArgb(0, 255, 255);
            case BoxKind.ProjAttack: return Color.FromArgb(255, 102, 255);
            default: return Color.FromArgb(0, 255, 0);
        }
    }
    void DrawObject(Graphics g, byte[] b, int o, bool projectile) {
        int sx = BitConverter.ToInt16(b, o + Addr.ScreenX);
        int sy = BitConverter.ToInt16(b, o + Addr.PosY) - 16;
        int flip = b[o + Addr.Facing] == 1 ? -1 : 1;      // box offsets are authored for a left-facing sprite
        int status = b[o + Addr.Status];
        // {offset, active bit (-1 = push box)}
        int[,] list = { { 0xA4, -1 }, { 0x9F, 3 }, { 0x9A, 2 }, { 0x95, 1 }, { 0x90, 0 } };
        for (int i = 0; i < 5; i++) {
            int a = o + list[i, 0], bit = list[i, 1];
            int id = b[a]; int vx = (sbyte)b[a + 1], vy = (sbyte)b[a + 2], rx = b[a + 3], ry = b[a + 4];
            if (rx == 0 && ry == 0 && vx == 0 && vy == 0) continue;
            BoxKind kind;
            if (bit < 0) { if (id == 0xFF || projectile) continue; kind = BoxKind.Push; }
            else {
                if ((status & (1 << bit)) == 0) continue;
                BoxKind? k = KindOf(id, projectile); if (k == null) continue;
                if ((k == BoxKind.Attack || k == BoxKind.ProjAttack) && bit == 1) continue;
                kind = k.Value;
            }
            float cx = sx + vx * flip, cy = sy + vy;
            RectangleF r = new RectangleF(offX + (cx - rx) * scaleX, offY + (cy - ry) * scaleY, rx * 2 * scaleX, ry * 2 * scaleY);
            using (Pen pen = new Pen(ColorOf(kind), kind == BoxKind.Push ? 1f : 2f)) g.DrawRectangle(pen, r.X, r.Y, r.Width, r.Height);
        }
        if (!projectile) {   // axis cross
            float ax = offX + sx * scaleX, ay = offY + sy * scaleY;
            g.DrawLine(Pens.White, ax - 8, ay, ax + 8, ay); g.DrawLine(Pens.White, ax, ay - 8, ax, ay + 8);
        }
    }
    void Label(Graphics g, string s, float x, float y, Brush brush) {
        g.DrawString(s, font, Brushes.Black, x + 1, y + 1); g.DrawString(s, font, brush, x, y);
    }
    protected override void OnPaint(PaintEventArgs e) {
        Graphics g = e.Graphics;
        if (!gameFocused) return;   // never draw over other windows
        g.TextRenderingHint = TextRenderingHint.SingleBitPerPixelGridFit;   // no anti-aliasing against the colour key
        if (State.InFight) {
            if (State.ShowBoxes) {
                for (int i = 0; i < Addr.ObjCount; i++) {
                    int o = i * Addr.ObjSize;
                    if (BitConverter.ToUInt32(pool, o) == 0 || pool[o + Addr.Status] == 0) continue;
                    DrawObject(g, pool, o, true);
                }
                DrawObject(g, p1, 0, false); DrawObject(g, p2, 0, false);
            }
            float top = offY + 34 * scaleY;
            Label(g, "HP " + p1[Addr.Health] + "/" + Addr.MaxHealth, offX + 20 * scaleX, top, Brushes.White);
            Label(g, "HP " + p2[Addr.Health] + "/" + Addr.MaxHealth, offX + 250 * scaleX, top, Brushes.White);
            if (p2[Addr.HitsTaken] > 0) Label(g, p2[Addr.HitsTaken] + " HIT", offX + 20 * scaleX, top + 18, Brushes.Yellow);
            if (p1[Addr.HitsTaken] > 0) Label(g, p1[Addr.HitsTaken] + " HIT", offX + 250 * scaleX, top + 18, Brushes.Yellow);
        }
        string mode = State.Recording ? "REC " + State.RecInput.Count + "f"
                    : State.Playing ? "PLAY " + State.PlayIndex + "/" + State.RecInput.Count + (State.Loop ? " LOOP" : "")
                    : "DUMMY " + State.StanceNames[State.Stance];
        string line = (State.InFight ? "" : "(waiting for a round) ") + mode + "   F1 box  F2 hp  F3 dummy  F4 time  F5 rec  F6 play  F7 loop  F8 quit";
        Label(g, line, 6, Height - 22, State.Recording ? Brushes.Red : Brushes.Lime);
        if (messageFrames > 0) Label(g, message, 6, Height - 42, Brushes.Yellow);
        if (Held(Keys.ControlKey)) {
            using (Pen pen = new Pen(Color.Orange, 1f)) g.DrawRectangle(pen, offX, offY, 320 * scaleX - 1, 224 * scaleY - 1);
            Label(g, string.Format("layout x={0:0} y={1:0} sx={2:0.000} sy={3:0.000}  Ctrl+arrows move, PgUp/PgDn size, Home/End width, 0 reset", offX, offY, scaleX, scaleY), 6, Height - 62, Brushes.Orange);
        }
    }

    [STAThread]
    static void Main() {
        SetProcessDPIAware();
        if (!Mem.Attach()) {
            MessageBox.Show("KingOfFighters98UM_x64.exe is not running (or could not be opened).", "KOF98 Trainer");
            return;
        }
        InputSource.Init();
        Thread worker = new Thread(InputWorker.Run); worker.IsBackground = true; worker.Priority = ThreadPriority.AboveNormal; worker.Start();
        Application.EnableVisualStyles();
        Application.Run(new Overlay());
        State.Running = false; worker.Join(1000);
        InputSource.Restore(); Mem.Detach();
    }
}
