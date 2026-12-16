const { App, Dialogs } = window.go.main
const $ = selector => document.querySelector(selector)
const modal = $('dialog')
const auth = $('#credentials')
const operation = $('#operation')
const basename = path => path.split(/[\\/]/).pop()

let register = false
let session = 0
let request = 0
let busy = false
let action, source, keyPath = ''
const keyPaths = new Map()

function message(element, text = '', error = false) {
  element.textContent = text
  element.hidden = !text
  element.classList.toggle('error', error)
}

function explain(error) {
  const text = error.message || String(error)
  const authScreen = !$('#auth').hidden
  if (text.startsWith('HTTP 401')) return 'Проверьте логин и пароль.'
  if (text.startsWith('HTTP 409')) return authScreen ? 'Этот логин уже занят.' : 'Путь уже занят. Укажите другое имя файла.'
  if (text.startsWith('HTTP 400')) return authScreen ? 'Проверьте длину логина и пароля. Уберите пробелы по краям логина.' : 'Укажите путь от корня, например /docs/Отчёт.pdf.'
  if (text.startsWith('HTTP 404')) return 'Файл уже удалён. Обновите список.'
  if (text.startsWith('HTTP 429')) return 'Сервер занят. Повторите вход чуть позже.'
  if (text.startsWith('HTTP 413')) return authScreen ? 'Слишком длинный логин или пароль.' : 'Размер зашифрованного файла превышает 1 ГиБ.'
  if (/connection refused|no such host|dial tcp|timeout/i.test(text)) return 'Сервер недоступен. Проверьте адрес и запустите сервер.'
  if (text.includes('no such file')) return 'Файл или папка не найдены. Проверьте выбранные пути.'
  if (text.includes('file exists') || text.includes('файл уже существует')) return 'Файл уже существует. Сохраните под другим именем.'
  if (text.includes('permission denied')) return 'Нет доступа к файлу. Выберите другую папку или проверьте права.'
  return text
}

function showError(error, target = $('#notice')) {
  if ($('#auth').hidden && /^(HTTP 401|сессия недействительна)/.test(error.message || String(error))) {
    signOut('Сессия завершена. Войдите заново.')
    return
  }
  message(target, explain(error), true)
}

function showPassword(visible) {
  $('#password').type = visible ? 'text' : 'password'
  $('#reveal').setAttribute('aria-pressed', String(visible))
  $('#reveal').setAttribute('aria-label', visible ? 'Скрыть пароль' : 'Показать пароль')
}

function switchMode(create) {
  register = create
  $('#signIn').setAttribute('aria-pressed', String(!create))
  $('#switchAuth').setAttribute('aria-pressed', String(create))
  $('#enter').textContent = create ? 'Создать аккаунт' : 'Войти'
  $('#password').value = ''
  showPassword(false)
  message($('#authError'))
  $('#login').focus()
}

function showFiles(visible) {
  $('#auth').hidden = visible
  $('#drive').hidden = !visible
  const ui = window.runtime
  ui.WindowSetTitle(visible ? 'Мои файлы' : 'Файловое хранилище')
  ui.WindowSetMinSize(visible ? 620 : 360, visible ? 440 : 330)
  ui.WindowSetSize(visible ? 800 : 416, visible ? 510 : 362)
  ui.WindowCenter()
}

$('#signIn').onclick = () => { if (register) switchMode(false) }
$('#switchAuth').onclick = () => { if (!register) switchMode(true) }
$('#reveal').onclick = () => showPassword($('#password').type === 'password')

auth.onsubmit = async event => {
  event.preventDefault()
  const login = $('#login').value
  const password = $('#password').value
  if (auth.querySelector('fieldset').disabled) return
  auth.querySelector('fieldset').disabled = true
  $('#enter').textContent = register ? 'Регистрация…' : 'Вход…'
  message($('#authError'))
  try {
    if (register) {
      await App.Register(login, password)
      switchMode(false)
    }
    await App.Login(login, password)
    session++
    showFiles(true)
    $('#username').textContent = login
    reload()
  } catch (error) {
    showError(error, $('#authError'))
  } finally {
    $('#password').value = ''
    showPassword(false)
    auth.querySelector('fieldset').disabled = false
    $('#enter').textContent = register ? 'Создать аккаунт' : 'Войти'
    if (!$('#auth').hidden) $('#password').focus()
  }
}

async function signOut(reason = '') {
  session++
  request++
  modal.close()
  showFiles(false)
  $('#files').replaceChildren()
  $('#username').textContent = $('#count').textContent = $('#chosen').textContent = ''
  $('#chosen').title = ''
  $('#empty').hidden = true
  $('#reload').disabled = false
  keyPaths.clear()
  source = ''
  operation.reset()
  selectKey('')
  message($('#notice'))
  setActivity('')
  switchMode(false)
  message($('#authError'), reason, true)
  auth.querySelector('fieldset').disabled = true
  try {
    await App.Logout()
  } finally {
    auth.querySelector('fieldset').disabled = false
    $('#login').focus()
  }
}

$('#exit').onclick = () => signOut()

function fileRow(file) {
  const row = $('#fileRow').content.firstElementChild.cloneNode(true)
  row.querySelector('bdi').textContent = file.path
  row.querySelector('bdi').title = file.path
  row.querySelector('.size').textContent = file.size.toLocaleString('ru-RU')
  row.querySelector('.get').onclick = () => openOperation('get', file.path)
  row.querySelector('.remove').onclick = () => openOperation('delete', file.path)
  row.querySelector('.remove').title = 'Удалить ' + file.path
  return row
}

async function reload() {
  const id = ++request
  $('#reload').disabled = true
  $('#reload').textContent = 'Обновление…'
  try {
    const files = await App.List() || []
    if (id !== request) return
    const rows = document.createDocumentFragment()
    for (const file of files) rows.append(fileRow(file))
    $('#files').replaceChildren(rows)
    $('#count').textContent = files.length
    $('#empty').hidden = files.length > 0
  } catch (error) {
    if (id === request) showError(error)
  } finally {
    if (id === request) {
      $('#reload').textContent = 'Обновить'
      $('#reload').disabled = false
    }
  }
}

$('#reload').onclick = () => {
  message($('#notice'))
  reload()
}

function selectKey(path) {
  keyPath = path
  $('#chooseKey bdi').textContent = path ? basename(path) : 'Выбрать файл…'
  $('#chooseKey span').hidden = !path
  $('#chooseKey').title = path
  toggleGenerator(false)
}

function toggleGenerator(enabled) {
  $('#generate').hidden = !enabled
  $('#chooseKey').hidden = enabled
  $('#newKey').textContent = enabled ? 'Выбрать готовый' : 'Создать ключ'
  $('#submit').disabled = enabled
  message($('#opError'))
}

$('#newKey').onclick = () => toggleGenerator($('#generate').hidden)
$('#cipher').onchange = () => {
  const mac = $('#cipher').value === 'macguffin'
  if (mac) $('#bits').value = '128'
  $('#bits').disabled = mac
}

const actions = {
  put: {
    title: 'Загрузка файла', button: 'Загрузить',
    hint: '',
    progress: 'Загружаем', result: 'Файл зашифрован и загружен'
  },
  get: {
    title: 'Скачивание файла', button: 'Сохранить как…',
    hint: 'Выберите ключ, которым зашифровали файл.',
    progress: 'Скачиваем', result: 'Файл расшифрован и сохранён'
  },
  delete: {
    title: 'Удалить с сервера?', button: 'Удалить',
    hint: 'Локальные копии сохранятся.',
    progress: 'Удаляем', result: 'Файл удалён с сервера'
  }
}

function openOperation(type, path) {
  if (!path || !$('#auth').hidden || busy || modal.open) return
  source = path
  action = type
  const { title, button, hint } = actions[type]
  $('#title').textContent = title
  $('#chosen').textContent = type === 'put' ? basename(path) : path
  $('#chosen').title = path
  $('#options').hidden = type !== 'put'
  $('#remote').required = type === 'put'
  // в имени из Finder буква «й» иногда состоит из двух символов
  $('#remote').value = type === 'put' ? '/' + basename(path).normalize('NFC') : path
  $('#newKey').hidden = type !== 'put'
  $('#keyArea').hidden = type === 'delete'
  $('#hint').textContent = hint
  $('#submit').textContent = button
  $('#submit').classList.toggle('danger', type === 'delete')
  selectKey(type === 'get' ? keyPaths.get(path) || '' : '')
  message($('#notice'))
  modal.showModal()
  if (type === 'delete') $('#cancel').focus()
}

$('#cancel').onclick = () => modal.close()
$('#drop').onclick = async () => {
  try {
    openOperation('put', await Dialogs.OpenFile('Выбрать файл для загрузки'))
  } catch (error) {
    showError(error)
  }
}

window.runtime.OnFileDrop((x, y, paths) => {
  if (!$('#auth').hidden || modal.open || busy) return
  if (paths.length !== 1) return message($('#notice'), 'Перетащите один файл.', true)
  openOperation('put', paths[0])
}, false)

const absolutePath = /^(\/|[A-Za-z]:[\\/])/

function canPaste() {
  return $('#auth').hidden && !modal.open && !busy
}

async function pasteFile(text) {
  try {
    if (text.startsWith('file://')) text = decodeURIComponent(new URL(text).pathname)
    if (!absolutePath.test(text) && Dialogs.CopiedPath) text = await Dialogs.CopiedPath()
    if (!absolutePath.test(text) || /[\r\n]/.test(text)) throw Error()
    openOperation('put', text)
  } catch {
    message($('#notice'), 'Вставьте путь к одному файлу или перетащите его в окно.', true)
  }
}

document.addEventListener('paste', event => {
  if (!canPaste()) return
  event.preventDefault()
  const data = event.clipboardData
  pasteFile(data.getData('text/uri-list') || data.getData('text/plain'))
})

if (Dialogs.CopiedPath) {
  $('#dropHint').textContent = 'Перетащите файл в окно или вставьте его через ⌘V.'
  document.addEventListener('keydown', event => {
    if (canPaste() && event.metaKey && event.code === 'KeyV' && !event.repeat) {
      event.preventDefault()
      pasteFile('')
    }
  })
}

$('#chooseKey').onclick = async () => {
  try {
    const path = await Dialogs.OpenFile('Выбрать ключ шифрования')
    if (path) selectKey(path)
  } catch (error) {
    showError(error, $('#opError'))
  }
}

$('#writeKey').onclick = async () => {
  try {
    const path = await Dialogs.NewKey(Number($('#bits').value))
    if (path) selectKey(path)
  } catch (error) {
    showError(error, $('#opError'))
  }
}

function setActivity(text) {
  busy = Boolean(text)
  message($('#activity'), text)
  $('#drop').disabled = busy
  $('#files').inert = busy
}

operation.onsubmit = async event => {
  event.preventDefault()
  if (busy || !$('#generate').hidden) return
  if (action !== 'delete' && !keyPath) return message($('#opError'), 'Выберите файл ключа.', true)
  const remote = $('#remote').value
  const { progress, result } = actions[action]
  const id = session
  let savePath
  try {
    if (action === 'get') {
      savePath = await Dialogs.SaveAs(remote)
      if (!savePath || id !== session) return
    }
    modal.close()
    setActivity(progress + ' ' + remote + '…')
    if (action === 'put') {
      await App.Upload(source, remote, $('#cipher').value, $('#mode').value.toLowerCase(), keyPath)
    } else if (action === 'get') {
      await App.Download(remote, savePath, keyPath)
    } else {
      await App.Delete(remote)
    }
    if (id !== session) return
    if (action === 'delete') keyPaths.delete(remote)
    else keyPaths.set(remote, keyPath)
    message($('#notice'), result + ' · ' + (savePath || remote))
    if (action !== 'get') reload()
  } catch (error) {
    if (id !== session) return
    if (!modal.open) modal.showModal()
    showError(error, $('#opError'))
  } finally {
    if (id === session) setActivity('')
  }
}

App.Server().then(address => {
  for (const label of document.querySelectorAll('.server span')) label.textContent = address
})
