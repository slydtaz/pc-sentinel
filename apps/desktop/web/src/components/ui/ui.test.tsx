import { fireEvent, render, screen, waitFor } from '@testing-library/react';
import { describe, expect, it, vi } from 'vitest';
import { useState } from 'react';
import { ConfirmDialog, ToastProvider, TooltipProvider, useToast } from './index';

function ConfirmHarness({ onConfirm }: { onConfirm: () => void }) {
  const [open, setOpen] = useState(false);
  return (
    <>
      <button type="button" onClick={() => setOpen(true)}>Abrir</button>
      <ConfirmDialog
        open={open}
        onOpenChange={setOpen}
        title="Apagar temporários?"
        description="Ação irreversível de teste."
        confirmation="APAGAR"
        confirmLabel="Apagar agora"
        onConfirm={onConfirm}
      />
    </>
  );
}

describe('ConfirmDialog', () => {
  it('só libera a ação depois de digitar a palavra exata', async () => {
    const onConfirm = vi.fn();
    render(<ConfirmHarness onConfirm={onConfirm} />);
    fireEvent.click(screen.getByRole('button', { name: 'Abrir' }));
    const confirmButton = screen.getByRole('button', { name: 'Apagar agora' });
    expect(confirmButton).toBeDisabled();

    const field = screen.getByLabelText(/Digite APAGAR para continuar/i);
    fireEvent.change(field, { target: { value: 'apagar' } });
    expect(confirmButton).toBeDisabled();

    fireEvent.change(field, { target: { value: 'APAGAR' } });
    expect(confirmButton).toBeEnabled();
    fireEvent.click(confirmButton);
    expect(onConfirm).toHaveBeenCalledTimes(1);
  });
});

function ToastHarness() {
  const toast = useToast();
  return (
    <TooltipProvider>
      <button type="button" onClick={() => toast.ok('Backup exportado', 'Arquivo salvo com sucesso.')}>
        Disparar
      </button>
    </TooltipProvider>
  );
}

describe('ToastProvider', () => {
  it('exibe toast de sucesso com título e descrição acessíveis', async () => {
    render(
      <ToastProvider>
        <ToastHarness />
      </ToastProvider>,
    );
    fireEvent.click(screen.getByRole('button', { name: 'Disparar' }));
    await waitFor(() => expect(screen.getByText('Backup exportado')).toBeInTheDocument());
    expect(screen.getByText('Arquivo salvo com sucesso.')).toBeInTheDocument();
  });
});
