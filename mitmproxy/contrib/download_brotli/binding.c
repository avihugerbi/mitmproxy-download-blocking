#define PY_SSIZE_T_CLEAN
#include <Python.h>
#include <brotli/decode.h>
#include "state.h"

static int read_history(void* context, size_t offset, uint8_t* out, size_t size) {
    PyObject* result = PyObject_CallMethod((PyObject*)context, "read", "Kn",
                                          (unsigned long long)offset, (Py_ssize_t)size);
    char* data;
    Py_ssize_t length;
    int ok = result && PyBytes_AsStringAndSize(result, &data, &length) == 0 &&
             length == (Py_ssize_t)size;
    if (ok) {
        memcpy(out, data, size);
    } else if (!PyErr_Occurred()) {
        PyErr_SetString(PyExc_OSError, "short Brotli history read");
    }
    Py_XDECREF(result);
    return ok;
}

static int write_history(void* context, const uint8_t* data, size_t size) {
    PyObject* result = PyObject_CallMethod((PyObject*)context, "write", "y#",
                                          data, (Py_ssize_t)size);
    if (!result) return 0;
    Py_DECREF(result);
    return 1;
}

static const char capsule_name[] = "mitmproxy._download_brotli.decoder";

static void destroy(PyObject* capsule) {
    BrotliDecoderDestroyInstance(PyCapsule_GetPointer(capsule, capsule_name));
}

static PyObject* create(PyObject* module, PyObject* ignored) {
    BrotliDecoderState* state = BrotliDecoderCreateInstance(NULL, NULL, NULL);
    if (!state) return PyErr_NoMemory();
    PyObject* capsule = PyCapsule_New(state, capsule_name, destroy);
    if (!capsule) BrotliDecoderDestroyInstance(state);
    return capsule;
}

static PyObject* process(PyObject* module, PyObject* args) {
    PyObject *capsule, *history;
    const uint8_t* input;
    Py_ssize_t length;
    if (!PyArg_ParseTuple(args, "Oy#O:process", &capsule, &input, &length, &history)) {
        return NULL;
    }
    BrotliDecoderState* state = PyCapsule_GetPointer(capsule, capsule_name);
    if (!state) return NULL;
    if (state->history_context) {
        PyErr_SetString(PyExc_RuntimeError, "Brotli decoder is already running");
        return NULL;
    }
    state->read_history = read_history;
    state->write_history = write_history;
    state->history_context = history;
    size_t available_in = (size_t)length;
    BrotliDecoderResult result;
    do {
        size_t available_out = BROTLI_DISK_RING_SIZE;
        result = BrotliDecoderDecompressStream(state, &available_in, &input,
                                               &available_out, NULL, NULL);
    } while (result == BROTLI_DECODER_RESULT_NEEDS_MORE_OUTPUT);
    state->history_context = NULL;
    if (PyErr_Occurred()) return NULL;
    if (result == BROTLI_DECODER_RESULT_ERROR || available_in) {
        PyErr_SetString(PyExc_ValueError, "invalid Brotli stream");
        return NULL;
    }
    return PyBool_FromLong(result == BROTLI_DECODER_RESULT_SUCCESS);
}

static PyMethodDef methods[] = {
    {"create", create, METH_NOARGS, NULL},
    {"process", process, METH_VARARGS, NULL},
    {NULL}
};
static struct PyModuleDef module = {PyModuleDef_HEAD_INIT, "_download_brotli", NULL, -1, methods};
PyMODINIT_FUNC PyInit__download_brotli(void) { return PyModule_Create(&module); }
