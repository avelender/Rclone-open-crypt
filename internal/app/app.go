//go:build windows

package app

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/wstr"
	"github.com/rodrigocfd/windigo/x/winsh"

	"github.com/avelender/Rclone-open-crypt/internal/crypt"
	"github.com/avelender/Rclone-open-crypt/internal/vfs"
)

const (
	appTitle      = "Rclone Open Crypt"
	cmdExtract    = 1001
	cmdProperties = 1002
)

// App holds the main window and its state.
type App struct {
	wnd *ui.Main

	btnOpenFolder *ui.Button
	btnOpenFile   *ui.Button
	btnLoadConf   *ui.Button
	btnOpen       *ui.Button
	editPassword  *ui.Edit
	editSalt      *ui.Edit
	chkShowPass   *ui.CheckBox
	cmbNameEnc    *ui.ComboBox
	chkDirNames   *ui.CheckBox
	cmbEncoding   *ui.ComboBox
	editSuffix    *ui.Edit
	chkNoData     *ui.CheckBox
	btnUp         *ui.Button
	lblPath       *ui.Static
	lv            *ui.ListView
	btnExtract    *ui.Button
	sb            *ui.StatusBar

	settings         Settings
	settingsFromConf bool
	initialPath      string
	rootPath         string
	root             *vfs.Root
	currentRel       string
	entries          []vfs.Entry
	sortCol          int
	sortAsc          bool
	lastOpenDir      string
	lastExtractDir   string

	overwriteAllSet bool
	overwriteAll    vfs.OverwriteAction
}

// Run builds the main window and runs the message loop. If initialPath is
// non-empty, it is opened after the window is created.
func Run(initialPath string) int {
	s := loadSettings()
	a := &App{
		settings:       s,
		initialPath:    initialPath,
		sortCol:        s.SortColumn,
		sortAsc:        s.SortAsc,
		lastOpenDir:    s.LastOpenDir,
		lastExtractDir: s.LastExtractDir,
	}
	a.buildWindow()
	return a.wnd.RunAsMain()
}

func (a *App) buildWindow() {
	hMenu, err := createContextMenu()
	if err != nil {
		panic(err)
	}
	appendMenuItem(hMenu, cmdExtract, "Extract...")
	appendMenuItem(hMenu, cmdProperties, "Properties")

	a.wnd = ui.NewMain(ui.OptsMain().
		Title(appTitle).
		ClassIconId(2).
		Center(true).
		Size(ui.Dpi(a.settings.WindowWidth, a.settings.WindowHeight)).
		Style(co.WS_CAPTION | co.WS_SYSMENU | co.WS_CLIPCHILDREN | co.WS_BORDER |
			co.WS_VISIBLE | co.WS_MINIMIZEBOX | co.WS_MAXIMIZEBOX | co.WS_SIZEBOX))

	a.btnOpenFolder = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(10, 10)).
		Width(ui.DpiX(120)).
		Height(ui.DpiY(26)).
		Text("Open folder..."))
	a.btnOpenFile = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(136, 10)).
		Width(ui.DpiX(110)).
		Height(ui.DpiY(26)).
		Text("Open file..."))
	a.btnLoadConf = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(252, 10)).
		Width(ui.DpiX(140)).
		Height(ui.DpiY(26)).
		Text("Load rclone.conf..."))
	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(405, 15)).
		Size(ui.Dpi(400, 20)).
		CtrlStyle(co.SS_LEFT|co.SS_NOPREFIX).
		Text("Drop an encrypted folder or file here"))

	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(10, 50)).
		Text("Password:"))
	a.editPassword = ui.NewEdit(a.wnd, ui.OptsEdit().
		Position(ui.Dpi(80, 46)).
		Width(ui.DpiX(220)).
		Height(ui.DpiY(24)).
		CtrlStyle(co.ES_PASSWORD|co.ES_AUTOHSCROLL))
	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(310, 50)).
		Text("Salt (password2):"))
	a.editSalt = ui.NewEdit(a.wnd, ui.OptsEdit().
		Position(ui.Dpi(420, 46)).
		Width(ui.DpiX(220)).
		Height(ui.DpiY(24)))
	a.btnOpen = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(650, 45)).
		Width(ui.DpiX(90)).
		Height(ui.DpiY(26)).
		Text("Open"))
	a.chkShowPass = ui.NewCheckBox(a.wnd, ui.OptsCheckBox().
		Position(ui.Dpi(750, 48)).
		Text("Show password"))

	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(10, 84)).
		Text("Name encryption:"))
	a.cmbNameEnc = ui.NewComboBox(a.wnd, ui.OptsComboBox().
		Position(ui.Dpi(120, 80)).
		Width(ui.DpiX(110)).
		Texts("standard", "obfuscate", "off").
		Select(0))
	a.chkDirNames = ui.NewCheckBox(a.wnd, ui.OptsCheckBox().
		Position(ui.Dpi(240, 82)).
		Text("Encrypt directory names").
		State(co.BST_CHECKED))
	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(400, 84)).
		Text("Encoding:"))
	a.cmbEncoding = ui.NewComboBox(a.wnd, ui.OptsComboBox().
		Position(ui.Dpi(465, 80)).
		Width(ui.DpiX(100)).
		Texts("base32", "base64", "base32768").
		Select(0))
	ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(575, 84)).
		Text("Suffix:"))
	a.editSuffix = ui.NewEdit(a.wnd, ui.OptsEdit().
		Position(ui.Dpi(625, 80)).
		Width(ui.DpiX(70)).
		Height(ui.DpiY(24)).
		Text(".bin"))
	a.chkNoData = ui.NewCheckBox(a.wnd, ui.OptsCheckBox().
		Position(ui.Dpi(705, 82)).
		Text("No data encryption"))

	a.btnUp = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(10, 114)).
		Width(ui.DpiX(60)).
		Height(ui.DpiY(26)).
		Text("Up"))
	a.lblPath = ui.NewStatic(a.wnd, ui.OptsStatic().
		Position(ui.Dpi(80, 118)).
		Size(ui.Dpi(880, 20)).
		CtrlStyle(co.SS_LEFT|co.SS_PATHELLIPSIS).
		Layout(ui.LAY_RESIZE_HOLD).
		Text("No encrypted data opened"))

	a.lv = ui.NewListView(a.wnd, ui.OptsListView().
		Position(ui.Dpi(10, 146)).
		Size(ui.Dpi(960, 470)).
		Layout(ui.LAY_RESIZE_RESIZE).
		Column("Name", ui.DpiX(380)).
		Column("Size", ui.DpiX(100)).
		Column("Modified", ui.DpiX(160)).
		Column("Type", ui.DpiX(100)).
		CtrlExStyle(co.LVS_EX_FULLROWSELECT|co.LVS_EX_DOUBLEBUFFER).
		ContextMenu(hMenu))

	a.btnExtract = ui.NewButton(a.wnd, ui.OptsButton().
		Position(ui.Dpi(10, 622)).
		Width(ui.DpiX(110)).
		Height(ui.DpiY(28)).
		Layout(ui.LAY_HOLD_MOVE).
		Text("Extract..."))

	a.sb = ui.NewStatusBar(a.wnd, ui.OptsStatusBar().
		FixedPart(ui.DpiX(300), "Ready").
		FlexPart(1, ""))

	a.applySettingsToControls()
	a.bindEvents()
}

func (a *App) applySettingsToControls() {
	a.setControlsFromOptions(crypt.Options{
		FilenameEncryption:      a.settings.FilenameEncryption,
		DirectoryNameEncryption: *a.settings.DirectoryNameEncryption,
		FilenameEncoding:        a.settings.FilenameEncoding,
		Suffix:                  a.settings.Suffix,
		NoDataEncryption:        a.settings.NoDataEncryption,
	})
}

func (a *App) bindEvents() {
	a.btnOpenFolder.On().BnClicked(func() { a.openFolderDialog() })
	a.btnOpenFile.On().BnClicked(func() { a.openFileDialog() })
	a.btnLoadConf.On().BnClicked(func() { a.loadRcloneConf() })
	a.btnOpen.On().BnClicked(func() { a.openRoot() })
	a.btnUp.On().BnClicked(func() { a.goUp() })
	a.btnExtract.On().BnClicked(func() { a.extractSelectedOrAll() })
	a.chkShowPass.On().BnClicked(func() { a.togglePasswordVisibility() })

	a.editPassword.OnSubclass().WmKeyDown(func(p ui.WmKey) {
		if p.VirtualKeyCode() == co.VK_RETURN {
			a.openRoot()
		}
	})
	a.editSalt.OnSubclass().WmKeyDown(func(p ui.WmKey) {
		if p.VirtualKeyCode() == co.VK_RETURN {
			a.openRoot()
		}
	})

	a.lv.On().NmDblClk(func(p *win.NMITEMACTIVATE) {
		if p.IItem < 0 {
			return
		}
		item := a.lv.Item(int(p.IItem))
		entry, ok := item.Data().(vfs.Entry)
		if !ok {
			return
		}
		if entry.IsDir {
			a.loadDir(entry.RelPath)
		} else {
			a.extractItems([]vfs.ExtractItem{{
				RelPath:    entry.RelPath,
				IsDir:      false,
				DecryptErr: entry.DecryptErr,
			}})
		}
	})
	a.lv.On().LvnColumnClick(func(p *win.NMLISTVIEW) {
		col := int(p.ISubItem)
		if col < 0 || col > 3 {
			return
		}
		if col == a.sortCol {
			a.sortAsc = !a.sortAsc
		} else {
			a.sortCol = col
			a.sortAsc = true
		}
		a.renderList()
	})
	a.lv.On().LvnItemChanged(func(p *win.NMLISTVIEW) {
		a.updateStatus()
	})
	a.lv.On().LvnKeyDown(func(p *win.NMLVKEYDOWN) {
		ctrl, _ := win.GetKeyState(co.VK_CONTROL)
		switch p.WVKey {
		case co.VK_RETURN:
			a.activateSelected()
		case co.VK_BACK:
			a.goUp()
		case co.VK_F5:
			a.refresh()
		case co.VK_E:
			if ctrl {
				a.extractSelectedOrAll()
			}
		case co.VK_O:
			if ctrl {
				a.openFolderDialog()
			}
		}
	})

	a.wnd.On().WmCreate(func(p ui.WmCreate) int {
		winsh.DragAcceptFiles(a.wnd.Hwnd(), true)
		a.editPassword.Focus()
		if a.initialPath != "" {
			a.setRootPath(a.initialPath)
		}
		return 0
	})
	a.wnd.On().WmDropFiles(func(p ui.WmDropFiles) {
		paths, err := p.HDrop().DragQueryFile()
		p.HDrop().DragFinish()
		if err != nil || len(paths) == 0 {
			return
		}
		if len(paths) > 1 {
			ui.MsgWarn(a.wnd, "Drop", "Multiple items dropped", "Only the first item will be opened.")
		}
		a.setRootPath(paths[0])
	})
	a.wnd.On().WmKeyDown(func(p ui.WmKey) {
		ctrl, _ := win.GetKeyState(co.VK_CONTROL)
		switch p.VirtualKeyCode() {
		case co.VK_O:
			if ctrl {
				a.openFolderDialog()
			}
		case co.VK_E:
			if ctrl {
				a.extractSelectedOrAll()
			}
		case co.VK_F5:
			a.refresh()
		case co.VK_BACK:
			a.goUp()
		}
	})
	a.wnd.On().WmCommand(cmdExtract, co.CMD_MENU, func() {
		a.extractSelectedOrAll()
	})
	a.wnd.On().WmCommand(cmdProperties, co.CMD_MENU, func() {
		a.showPropertiesSelected()
	})
	a.wnd.On().WmDestroy(func() {
		a.saveWindowSettings()
	})
}

func createContextMenu() (win.HMENU, error) {
	hMenu, err := win.CreatePopupMenu()
	if err != nil {
		return 0, err
	}
	return hMenu, nil
}

func appendMenuItem(hMenu win.HMENU, cmdID uint16, text string) {
	buf := wstr.EncodeToSlice(text)
	var mii win.MENUITEMINFO
	mii.SetCbSize()
	mii.FMask = co.MIIM_ID | co.MIIM_STRING | co.MIIM_FTYPE
	mii.FType = co.MFT_STRING
	mii.WId = uint32(cmdID)
	mii.DwTypeData = &buf[0]
	mii.Cch = uint32(len(buf) - 1)
	_ = hMenu.InsertMenuItemByCmd(cmdID, &mii)
}

func (a *App) openFolderDialog() {
	p, ok, err := chooseFolder(a.wnd.Hwnd(), "Open encrypted folder", a.lastOpenDir)
	if err != nil {
		ui.MsgError(a.wnd, "Open folder", "Could not open the folder dialog", err.Error())
		return
	}
	if !ok {
		return
	}
	a.setRootPath(p)
}

func (a *App) openFileDialog() {
	p, ok, err := chooseFile(a.wnd.Hwnd(), "Open encrypted file", a.lastOpenDir, []winsh.COMDLG_FILTERSPEC{
		{Name: "All files (*.*)", Spec: "*.*"},
	})
	if err != nil {
		ui.MsgError(a.wnd, "Open file", "Could not open the file dialog", err.Error())
		return
	}
	if !ok {
		return
	}
	a.setRootPath(p)
}

func (a *App) setRootPath(p string) {
	a.rootPath = p
	a.root = nil
	a.currentRel = ""
	a.entries = nil
	a.renderList()
	a.lblPath.Hwnd().SetWindowText("Selected: " + p)
	a.setStatus("Selected: " + p + ". Enter password and click Open.")

	if abs, err := filepath.Abs(p); err == nil {
		if fi, err := os.Stat(abs); err == nil && fi.IsDir() {
			a.lastOpenDir = abs
		} else {
			a.lastOpenDir = filepath.Dir(abs)
		}
	}

	if !a.settingsFromConf && a.controlsAtDefaults() {
		detected := vfs.DetectNameSettings(p)
		a.setControlsFromOptions(detected)
	}

	if strings.TrimSpace(a.editPassword.Text()) != "" {
		a.openRoot()
	}
}

func (a *App) openRoot() {
	if a.rootPath == "" {
		ui.MsgWarn(a.wnd, "Open", "No folder or file selected", "Choose an encrypted folder/file or drop it into the window.")
		return
	}
	if a.editPassword.Text() == "" {
		ui.MsgWarn(a.wnd, "Open", "Password required", "Enter the rclone crypt password.")
		return
	}

	opts := a.optionsFromControls()
	cipher, err := crypt.NewCipher(opts)
	if err != nil {
		ui.MsgError(a.wnd, "Open", "Invalid crypt settings", err.Error())
		return
	}
	root, err := vfs.OpenRoot(a.rootPath, cipher)
	if err != nil {
		ui.MsgError(a.wnd, "Open", "Could not open the encrypted data", err.Error())
		return
	}
	if err := root.Validate(); err != nil {
		if errors.Is(err, vfs.ErrWrongPassword) {
			ui.MsgError(a.wnd, "Open", "Wrong password or salt",
				"The password/salt could not decrypt this data. Check the password, salt, and Advanced name settings.")
		} else {
			ui.MsgError(a.wnd, "Open", "Could not open the encrypted data", err.Error())
		}
		return
	}

	a.root = root
	a.currentRel = ""
	a.overwriteAllSet = false

	if root.IsSingleFile {
		a.entries = []vfs.Entry{*root.Single}
		a.renderList()
		a.lblPath.Hwnd().SetWindowText(root.Single.Name)
		a.wnd.Hwnd().SetWindowText(appTitle + " - " + root.Single.Name)
		a.setStatus("Single encrypted file")
	} else {
		a.loadDir("")
		a.wnd.Hwnd().SetWindowText(appTitle + " - " + a.rootDisplayName())
	}
}

// rootDisplayName returns the decrypted name of the opened folder when
// possible, falling back to the on-disk name.
func (a *App) rootDisplayName() string {
	if a.root != nil && a.root.IsSingleFile && a.root.Single != nil {
		return a.root.Single.Name
	}
	base := filepath.Base(a.rootPath)
	if a.root != nil {
		if dec, err := a.root.Cipher.DecryptDirName(base); err == nil && dec != "" {
			return dec
		}
	}
	return base
}

func (a *App) loadDir(rel string) {
	if a.root == nil || a.root.IsSingleFile {
		return
	}
	entries, err := a.root.ListDir(rel)
	if err != nil {
		ui.MsgError(a.wnd, "Open folder", "Could not list the folder", err.Error())
		return
	}
	a.currentRel = rel
	a.entries = entries
	a.renderList()

	display := a.rootDisplayName()
	if rel != "" {
		display += " / " + strings.ReplaceAll(rel, "/", " / ")
	}
	a.lblPath.Hwnd().SetWindowText(display)
	a.updateStatus()
}

func (a *App) goUp() {
	if a.root == nil || a.root.IsSingleFile || a.currentRel == "" {
		return
	}
	parent := path.Dir(a.currentRel)
	if parent == "." {
		parent = ""
	}
	a.loadDir(parent)
}

func (a *App) refresh() {
	if a.root == nil {
		return
	}
	if a.root.IsSingleFile {
		a.openRoot()
		return
	}
	a.loadDir(a.currentRel)
}

func (a *App) renderList() {
	a.sortEntries()
	a.lv.SetRedraw(false)
	a.lv.DeleteAllItems()
	for _, entry := range a.entries {
		name := entry.Name
		if entry.DecryptErr != nil {
			name = "[?] " + name
		}
		sizeStr := ""
		if !entry.IsDir {
			sizeStr = formatSize(entry.Size)
		}
		item := a.lv.AddItem(name, sizeStr, formatTime(entry.ModTime), typeString(entry.IsDir))
		item.SetData(entry)
	}
	a.lv.SetRedraw(true)
	a.updateSortArrows()
	a.updateStatus()
}

func (a *App) sortEntries() {
	sort.SliceStable(a.entries, func(i, j int) bool {
		ei, ej := a.entries[i], a.entries[j]
		if ei.IsDir != ej.IsDir {
			return ei.IsDir
		}
		cmp := 0
		switch a.sortCol {
		case 1:
			if ei.Size < ej.Size {
				cmp = -1
			} else if ei.Size > ej.Size {
				cmp = 1
			}
		case 2:
			if ei.ModTime.Before(ej.ModTime) {
				cmp = -1
			} else if ei.ModTime.After(ej.ModTime) {
				cmp = 1
			}
		case 3:
			cmp = strings.Compare(typeString(ei.IsDir), typeString(ej.IsDir))
		default:
			cmp = strings.Compare(strings.ToLower(ei.Name), strings.ToLower(ej.Name))
			if cmp == 0 {
				cmp = strings.Compare(ei.Name, ej.Name)
			}
		}
		if cmp == 0 {
			cmp = strings.Compare(strings.ToLower(ei.Name), strings.ToLower(ej.Name))
			if cmp == 0 {
				cmp = strings.Compare(ei.Name, ej.Name)
			}
		}
		if a.sortAsc {
			return cmp < 0
		}
		return cmp > 0
	})
}

func (a *App) updateSortArrows() {
	for i := 0; i < 4; i++ {
		a.lv.Col(i).SetSortArrow(co.HDF_NONE)
	}
	if a.sortCol >= 0 && a.sortCol < 4 {
		if a.sortAsc {
			a.lv.Col(a.sortCol).SetSortArrow(co.HDF_SORTUP)
		} else {
			a.lv.Col(a.sortCol).SetSortArrow(co.HDF_SORTDOWN)
		}
	}
}

func (a *App) updateStatus() {
	if a.root == nil {
		a.sb.Part(0).SetText("Ready")
		a.sb.Part(1).SetText("")
		return
	}
	files, dirs := 0, 0
	var total int64
	undecryptable := 0
	for _, e := range a.entries {
		if e.IsDir {
			dirs++
		} else {
			files++
			total += e.Size
		}
		if e.DecryptErr != nil {
			undecryptable++
		}
	}
	text := fmt.Sprintf("Files: %d, Folders: %d, Size: %s", files, dirs, formatSize(total))
	if undecryptable > 0 {
		text += fmt.Sprintf(", Undecryptable: %d", undecryptable)
	}
	a.sb.Part(0).SetText(text)

	selected := a.lv.SelectedItems()
	if len(selected) == 0 {
		a.sb.Part(1).SetText("")
		return
	}
	var selSize int64
	for _, item := range selected {
		if e, ok := item.Data().(vfs.Entry); ok && !e.IsDir {
			selSize += e.Size
		}
	}
	a.sb.Part(1).SetText(fmt.Sprintf("Selected: %d (%s)", len(selected), formatSize(selSize)))
}

func (a *App) selectedEntries() []vfs.Entry {
	items := a.lv.SelectedItems()
	out := make([]vfs.Entry, 0, len(items))
	for _, item := range items {
		if e, ok := item.Data().(vfs.Entry); ok {
			out = append(out, e)
		}
	}
	return out
}

func (a *App) activateSelected() {
	entries := a.selectedEntries()
	if len(entries) == 0 {
		return
	}
	entry := entries[0]
	if entry.IsDir {
		a.loadDir(entry.RelPath)
		return
	}
	a.extractItems([]vfs.ExtractItem{{
		RelPath:    entry.RelPath,
		IsDir:      false,
		DecryptErr: entry.DecryptErr,
	}})
}

func (a *App) extractSelectedOrAll() {
	if a.root == nil {
		ui.MsgWarn(a.wnd, "Extract", "No encrypted data opened", "Open an encrypted folder or file first.")
		return
	}
	entries := a.selectedEntries()
	if len(entries) == 0 {
		entries = a.entries
	}
	if len(entries) == 0 {
		ui.MsgWarn(a.wnd, "Extract", "Nothing to extract", "The current folder is empty.")
		return
	}
	items := make([]vfs.ExtractItem, 0, len(entries))
	for _, e := range entries {
		items = append(items, vfs.ExtractItem{
			RelPath:    e.RelPath,
			IsDir:      e.IsDir,
			DecryptErr: e.DecryptErr,
		})
	}
	a.extractItems(items)
}

func (a *App) extractItems(items []vfs.ExtractItem) {
	if a.root == nil {
		ui.MsgWarn(a.wnd, "Extract", "No encrypted data opened", "Open an encrypted folder or file first.")
		return
	}
	if len(items) == 0 {
		ui.MsgWarn(a.wnd, "Extract", "Nothing selected", "Select a file or folder to extract.")
		return
	}

	dest, ok, err := chooseFolder(a.wnd.Hwnd(), "Extract to folder", a.lastExtractDir)
	if err != nil {
		ui.MsgError(a.wnd, "Extract", "Could not open the folder dialog", err.Error())
		return
	}
	if !ok {
		return
	}
	if !a.root.IsSingleFile && isPathInside(a.root.Path, dest) {
		ui.MsgError(a.wnd, "Extract", "Invalid destination",
			"Choose a destination outside the encrypted folder.")
		return
	}
	a.lastExtractDir = dest
	a.overwriteAllSet = false

	result, err := a.extractWithProgress(items, dest)
	if err != nil {
		if errors.Is(err, context.Canceled) {
			ui.MsgWarn(a.wnd, "Extract", "Extraction cancelled", "Some files may have been extracted.")
		} else {
			ui.MsgError(a.wnd, "Extract", "Extraction failed", err.Error())
		}
		return
	}

	if len(result.Errors) > 0 {
		var b strings.Builder
		for i, e := range result.Errors {
			if i >= 10 {
				fmt.Fprintf(&b, "\n... and %d more", len(result.Errors)-10)
				break
			}
			fmt.Fprintf(&b, "%s: %v\n", e.RelPath, e.Err)
		}
		ui.MsgWarn(a.wnd, "Extract",
			fmt.Sprintf("Extracted %d files, %d errors", result.FilesExtracted, len(result.Errors)),
			b.String())
		return
	}
	ui.MsgOk(a.wnd, "Extract", "Extraction complete",
		fmt.Sprintf("Extracted %d files (%s).", result.FilesExtracted, formatSize(result.BytesExtracted)))
}

func (a *App) extractWithProgress(items []vfs.ExtractItem, dest string) (vfs.ExtractResult, error) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	var result vfs.ExtractResult
	var extractErr error
	done := make(chan struct{})

	modal := ui.NewModal(a.wnd, ui.OptsModal().
		Title("Extracting").
		Size(ui.Dpi(560, 180)))
	lbl := ui.NewStatic(modal, ui.OptsStatic().
		Position(ui.Dpi(15, 15)).
		Size(ui.Dpi(530, 40)).
		Text("Preparing..."))
	pb := ui.NewProgressBar(modal, ui.OptsProgressBar().
		Position(ui.Dpi(15, 60)).
		Size(ui.Dpi(530, 24)).
		Range(0, 1000))
	btnCancel := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(455, 100)).
		Width(ui.DpiX(90)).
		Text("Cancel"))

	var closed atomic.Bool
	modal.On().WmDestroy(func() {
		closed.Store(true)
		cancel()
	})
	btnCancel.On().BnClicked(func() {
		cancel()
		btnCancel.SetText("Cancelling...")
		btnCancel.Hwnd().EnableWindow(false)
	})
	modal.On().WmCreate(func(p ui.WmCreate) int {
		go func() {
			defer close(done)
			result, extractErr = vfs.Extract(ctx, a.root, items, dest, vfs.ExtractOptions{
				Overwrite: func(destPath string) vfs.OverwriteAction {
					if a.overwriteAllSet {
						return a.overwriteAll
					}
					var action vfs.OverwriteAction
					var applyAll bool
					modal.UiThread(func() {
						action, applyAll = askOverwrite(modal, destPath)
					})
					if applyAll {
						a.overwriteAll = action
						a.overwriteAllSet = true
					}
					return action
				},
				OnProgress: func(p vfs.Progress) {
					if closed.Load() {
						return
					}
					modal.UiThread(func() {
						if closed.Load() {
							return
						}
						lbl.Hwnd().SetWindowText("Extracting: " + p.CurrentFile)
						if p.BytesTotal > 0 {
							pos := int(p.BytesDone * 1000 / p.BytesTotal)
							if pos > 1000 {
								pos = 1000
							}
							pb.SetPos(pos)
						} else if p.FilesTotal > 0 {
							pos := int(p.FilesDone * 1000 / p.FilesTotal)
							if pos > 1000 {
								pos = 1000
							}
							pb.SetPos(pos)
						}
					})
				},
			})
			if !closed.Load() {
				modal.UiThread(func() {
					if !closed.Load() {
						modal.Hwnd().SendMessage(co.WM_CLOSE, 0, 0)
					}
				})
			}
		}()
		return 0
	})

	modal.ShowModal()
	<-done
	return result, extractErr
}

func (a *App) showPropertiesSelected() {
	entries := a.selectedEntries()
	if len(entries) == 0 {
		ui.MsgWarn(a.wnd, "Properties", "Nothing selected", "Select a file or folder first.")
		return
	}
	e := entries[0]
	var b strings.Builder
	fmt.Fprintf(&b, "Name: %s\n", e.Name)
	fmt.Fprintf(&b, "Encrypted name: %s\n", e.EncryptedName)
	fmt.Fprintf(&b, "Type: %s\n", typeString(e.IsDir))
	if !e.IsDir {
		fmt.Fprintf(&b, "Size: %s (%d bytes)\n", formatSize(e.Size), e.Size)
	}
	fmt.Fprintf(&b, "Modified: %s\n", formatTime(e.ModTime))
	fmt.Fprintf(&b, "Relative path: %s\n", e.RelPath)
	if e.DecryptErr != nil {
		fmt.Fprintf(&b, "Decryption error: %v\n", e.DecryptErr)
	}
	if len(entries) > 1 {
		fmt.Fprintf(&b, "\n(%d items selected; showing the first one)", len(entries))
	}
	ui.MsgOk(a.wnd, "Properties", e.Name, b.String())
}

func (a *App) loadRcloneConf() {
	p, ok, err := chooseFile(a.wnd.Hwnd(), "Load rclone.conf", a.lastOpenDir, []winsh.COMDLG_FILTERSPEC{
		{Name: "rclone config (*.conf)", Spec: "*.conf"},
		{Name: "All files (*.*)", Spec: "*.*"},
	})
	if err != nil {
		ui.MsgError(a.wnd, "Load rclone.conf", "Could not open the file dialog", err.Error())
		return
	}
	if !ok {
		return
	}
	remotes, err := crypt.LoadRcloneConf(p)
	if err != nil {
		if errors.Is(err, crypt.ErrConfigEncrypted) {
			ui.MsgWarn(a.wnd, "Load rclone.conf", "Encrypted config",
				"This rclone.conf is protected by a configuration password. This is not supported yet.")
		} else {
			ui.MsgError(a.wnd, "Load rclone.conf", "Could not read rclone.conf", err.Error())
		}
		return
	}
	if len(remotes) == 0 {
		ui.MsgWarn(a.wnd, "Load rclone.conf", "No crypt remotes",
			"No crypt remotes were found in this file.")
		return
	}

	idx := 0
	if len(remotes) > 1 {
		names := make([]string, len(remotes))
		for i, r := range remotes {
			names[i] = r.Name
		}
		idx, ok = selectRemote(a.wnd, names)
		if !ok || idx < 0 || idx >= len(remotes) {
			return
		}
	}

	r := remotes[idx]
	a.editPassword.SetText(r.Options.Password)
	a.editSalt.SetText(r.Options.Salt)
	a.setControlsFromOptions(r.Options)
	a.settingsFromConf = true
	a.setStatus("Loaded crypt remote: " + r.Name)
	if a.rootPath != "" {
		a.openRoot()
	}
}

func (a *App) optionsFromControls() crypt.Options {
	opts := crypt.DefaultOptions()
	opts.Password = a.editPassword.Text()
	opts.Salt = a.editSalt.Text()
	opts.FilenameEncryption = a.cmbNameEnc.CurrentText()
	opts.DirectoryNameEncryption = a.chkDirNames.IsChecked()
	opts.FilenameEncoding = a.cmbEncoding.CurrentText()
	opts.Suffix = a.editSuffix.Text()
	opts.NoDataEncryption = a.chkNoData.IsChecked()
	return opts
}

func (a *App) controlsAtDefaults() bool {
	d := crypt.DefaultOptions()
	return strings.EqualFold(a.cmbNameEnc.CurrentText(), d.FilenameEncryption) &&
		a.chkDirNames.IsChecked() == d.DirectoryNameEncryption &&
		strings.EqualFold(a.cmbEncoding.CurrentText(), d.FilenameEncoding) &&
		strings.EqualFold(a.editSuffix.Text(), d.Suffix) &&
		a.chkNoData.IsChecked() == d.NoDataEncryption
}

func (a *App) setControlsFromOptions(opts crypt.Options) {
	if idx := indexOfFold([]string{"standard", "obfuscate", "off"}, opts.FilenameEncryption); idx >= 0 {
		a.cmbNameEnc.SelectIndex(idx)
	} else {
		a.cmbNameEnc.SelectIndex(0)
	}
	a.chkDirNames.SetCheck(opts.DirectoryNameEncryption)
	if idx := indexOfFold([]string{"base32", "base64", "base32768"}, opts.FilenameEncoding); idx >= 0 {
		a.cmbEncoding.SelectIndex(idx)
	} else {
		a.cmbEncoding.SelectIndex(0)
	}
	a.editSuffix.SetText(opts.Suffix)
	a.chkNoData.SetCheck(opts.NoDataEncryption)
}

func indexOfFold(list []string, value string) int {
	for i, s := range list {
		if strings.EqualFold(s, value) {
			return i
		}
	}
	return -1
}

func (a *App) togglePasswordVisibility() {
	if a.chkShowPass.IsChecked() {
		a.editPassword.Hwnd().SendMessage(co.EM_SETPASSWORDCHAR, 0, 0)
	} else {
		a.editPassword.Hwnd().SendMessage(co.EM_SETPASSWORDCHAR, win.WPARAM('*'), 0)
	}
	_ = a.editPassword.Hwnd().InvalidateRect(nil, true)
}

func (a *App) setStatus(text string) {
	a.sb.Part(0).SetText(text)
	a.sb.Part(1).SetText("")
}

func isPathInside(parent, child string) bool {
	p, err := filepath.Abs(parent)
	if err != nil {
		return false
	}
	c, err := filepath.Abs(child)
	if err != nil {
		return false
	}
	rel, err := filepath.Rel(p, c)
	if err != nil {
		return false
	}
	if rel == "." {
		return true
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func (a *App) saveWindowSettings() {
	if !a.wnd.Hwnd().IsZoomed() {
		if rc, err := a.wnd.Hwnd().GetClientRect(); err == nil {
			a.settings.WindowWidth = int(rc.Right - rc.Left)
			a.settings.WindowHeight = int(rc.Bottom - rc.Top)
		}
	}
	a.settings.LastOpenDir = a.lastOpenDir
	a.settings.LastExtractDir = a.lastExtractDir
	a.settings.FilenameEncryption = a.cmbNameEnc.CurrentText()
	dirEnc := a.chkDirNames.IsChecked()
	a.settings.DirectoryNameEncryption = &dirEnc
	a.settings.FilenameEncoding = a.cmbEncoding.CurrentText()
	a.settings.Suffix = a.editSuffix.Text()
	a.settings.NoDataEncryption = a.chkNoData.IsChecked()
	a.settings.SortColumn = a.sortCol
	a.settings.SortAsc = a.sortAsc
	_ = saveSettings(a.settings)
}
