//go:build windows

package app

import (
	"github.com/rodrigocfd/windigo/co"
	"github.com/rodrigocfd/windigo/ui"
	"github.com/rodrigocfd/windigo/win"
	"github.com/rodrigocfd/windigo/x/cosh"
	"github.com/rodrigocfd/windigo/x/winsh"

	"github.com/avelender/Rclone-open-crypt/internal/vfs"
)

func showOpenDialog(parent win.HWND, title string, pickFolders bool, initialDir string, filters []winsh.COMDLG_FILTERSPEC) (string, bool, error) {
	rel := win.NewOleReleaser()
	defer rel.Release()

	var fod *winsh.IFileOpenDialog
	if err := win.CoCreateInstance(rel, &cosh.CLSID_FileOpenDialog, nil, co.CLSCTX_INPROC_SERVER, &fod); err != nil {
		return "", false, err
	}

	opts, err := fod.GetOptions()
	if err != nil {
		return "", false, err
	}
	opts |= cosh.FOS_FORCEFILESYSTEM | cosh.FOS_PATHMUSTEXIST
	if pickFolders {
		opts |= cosh.FOS_PICKFOLDERS
	} else {
		opts |= cosh.FOS_FILEMUSTEXIST
	}
	if err := fod.SetOptions(opts); err != nil {
		return "", false, err
	}
	_ = fod.SetTitle(title)
	if len(filters) > 0 {
		_ = fod.SetFileTypes(filters)
		_ = fod.SetFileTypeIndex(1)
	}
	if initialDir != "" {
		var item *winsh.IShellItem
		if err := winsh.SHCreateItemFromParsingName(rel, initialDir, &item); err == nil {
			_ = fod.SetFolder(item)
		}
	}

	ok, err := fod.Show(parent)
	if err != nil {
		return "", false, err
	}
	if !ok {
		return "", false, nil
	}
	item, err := fod.GetResult(rel)
	if err != nil {
		return "", false, err
	}
	path, err := item.GetDisplayName(cosh.SIGDN_FILESYSPATH)
	if err != nil {
		return "", false, err
	}
	return path, true, nil
}

func chooseFolder(parent win.HWND, title, initialDir string) (string, bool, error) {
	return showOpenDialog(parent, title, true, initialDir, nil)
}

func chooseFile(parent win.HWND, title, initialDir string, filters []winsh.COMDLG_FILTERSPEC) (string, bool, error) {
	return showOpenDialog(parent, title, false, initialDir, filters)
}

func askOverwrite(parent ui.Parent, destPath string) (vfs.OverwriteAction, bool) {
	action := vfs.OverwriteSkip
	applyAll := false

	modal := ui.NewModal(parent, ui.OptsModal().Title("File already exists").Size(ui.Dpi(560, 210)))
	ui.NewStatic(modal, ui.OptsStatic().
		Position(ui.Dpi(15, 15)).
		Size(ui.Dpi(530, 60)).
		Text("The destination file already exists:\n"+destPath))
	chkAll := ui.NewCheckBox(modal, ui.OptsCheckBox().
		Position(ui.Dpi(15, 85)).
		Text("Apply to all remaining files"))
	btnReplace := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(15, 125)).
		Width(ui.DpiX(110)).
		Text("Replace"))
	btnSkip := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(135, 125)).
		Width(ui.DpiX(110)).
		Text("Skip"))
	btnRename := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(255, 125)).
		Width(ui.DpiX(110)).
		Text("Rename"))

	closeModal := func() {
		modal.Hwnd().SendMessage(co.WM_CLOSE, 0, 0)
	}
	btnReplace.On().BnClicked(func() {
		action = vfs.OverwriteReplace
		applyAll = chkAll.IsChecked()
		closeModal()
	})
	btnSkip.On().BnClicked(func() {
		action = vfs.OverwriteSkip
		applyAll = chkAll.IsChecked()
		closeModal()
	})
	btnRename.On().BnClicked(func() {
		action = vfs.OverwriteRename
		applyAll = chkAll.IsChecked()
		closeModal()
	})

	modal.ShowModal()
	return action, applyAll
}

func selectRemote(parent ui.Parent, names []string) (int, bool) {
	selected := -1
	ok := false

	modal := ui.NewModal(parent, ui.OptsModal().Title("Select crypt remote").Size(ui.Dpi(420, 160)))
	ui.NewStatic(modal, ui.OptsStatic().
		Position(ui.Dpi(15, 15)).
		Text("Choose a crypt remote from rclone.conf:"))
	cmb := ui.NewComboBox(modal, ui.OptsComboBox().
		Position(ui.Dpi(15, 45)).
		Width(ui.DpiX(390)).
		Texts(names...).
		Select(0))
	btnOK := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(215, 90)).
		Width(ui.DpiX(90)).
		Text("OK"))
	btnCancel := ui.NewButton(modal, ui.OptsButton().
		Position(ui.Dpi(315, 90)).
		Width(ui.DpiX(90)).
		Text("Cancel"))

	closeModal := func() {
		modal.Hwnd().SendMessage(co.WM_CLOSE, 0, 0)
	}
	btnOK.On().BnClicked(func() {
		selected = cmb.SelectedIndex()
		ok = true
		closeModal()
	})
	btnCancel.On().BnClicked(func() {
		closeModal()
	})

	modal.ShowModal()
	return selected, ok
}
