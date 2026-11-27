import { fireEvent, render, screen } from '@testing-library/react';
import userEvent from '@testing-library/user-event';
import { beforeEach, describe, expect, it, vi } from 'vitest';
import App from '../App';

describe('PII Shield Integrated Application UI', () => {
  beforeEach(() => {
    vi.stubGlobal(
      'fetch',
      vi.fn(async () => {
        throw new Error('Offline browser mode');
      })
    );
  });

  it('renders CipherVeil brand, preserved shield hero, 3D cube faces, and zero-egress badge', () => {
    render(<App />);

    expect(screen.getAllByText(/CipherVeil/i).length).toBeGreaterThanOrEqual(2);
    expect(screen.getByText(/100% on-device · zero raw PII egress/i)).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: /Your data never leaves this tab\./i })).toBeInTheDocument();
    expect(screen.getByRole('heading', { name: 'Sanitize' })).toBeInTheDocument();
    expect(screen.getByTestId('diff-original-pane')).toBeInTheDocument();
    expect(screen.getByTestId('diff-sanitized-pane')).toBeInTheDocument();
  });

  it('loads noisy sample on 1-click and switches cleanly across all 3 redaction modes', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getByRole('button', { name: /Load noisy sample/i }));
    expect(screen.getByText(/12 items found/i)).toBeInTheDocument();
    expect(screen.getByText(/Ignored non-Luhn \/ invalid: 1/i)).toBeInTheDocument();
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('[REDACTED]');
    // Order ref 1234 5678 9012 3456 must NOT be redacted
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('1234 5678 9012 3456');

    await user.click(screen.getByRole('radio', { name: /Partial mask/i }));
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('XXXX-XXXX-XXXX-1111');
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('XXXX XXXX 0124');

    await user.click(screen.getByRole('radio', { name: /Pseudonymize/i }));
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('USER_01');
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('CARD_01');
    expect(screen.getByRole('table')).toBeInTheDocument();
  });

  it('handles .csv file uploads locally and preserves non-Luhn order IDs', async () => {
    render(<App />);

    const fileInput = screen.getByLabelText(/Upload \.txt or \.csv file/i);
    const csvContent =
      'user,email,card\n"Doe, Jane",jane@example.com,4532015128300362\n"Order, Ref",ref@example.com,1234567890123456';
    const file = new File([csvContent], 'customers.csv', { type: 'text/csv' });
    Object.defineProperty(file, 'text', {
      value: async () => csvContent,
    });

    fireEvent.change(fileInput, { target: { files: [file] } });

    expect(await screen.findByText(/CSV Column Awareness/i)).toBeInTheDocument();
    expect(screen.getByTestId('diff-sanitized-pane').textContent).toContain('1234567890123456');
    expect(screen.getByTestId('diff-sanitized-pane').textContent).not.toContain('4532015128300362');
  });

  it('safely renders HTML/script-like input without XSS execution', async () => {
    const user = userEvent.setup();
    render(<App />);

    const textarea = screen.getByLabelText(/Input text/i);
    await user.type(textarea, '<img src=x onerror=alert(1)> contact@safe-test.org');

    const sanitizedPane = screen.getByTestId('diff-sanitized-pane');
    expect(sanitizedPane.querySelector('img')).toBeNull();
    expect(sanitizedPane.textContent).toContain('<img src=x onerror=alert(1)>');
  });

  it('opens Prompt log from footer and records a new anonymized rule iteration', async () => {
    const user = userEvent.setup();
    render(<App />);

    await user.click(screen.getAllByRole('button', { name: /Prompt log/i })[0]);
    expect(screen.getByText(/Prompt Log & Isolated Policy Advisor/i)).toBeInTheDocument();

    await user.type(screen.getByLabelText(/Iteration Stage/i), 'Verhoeff Tuning');
    await user.type(
      screen.getByLabelText(/Prompt \/ Design Instruction/i),
      'Verify Verhoeff checksum toggle works locally without egress'
    );
    await user.type(
      screen.getByLabelText(/Rule \/ Implementation Outcome/i),
      'Verified UIDAI checksum filter'
    );

    await user.click(screen.getByRole('button', { name: /Add to Prompt Log/i }));
    expect(await screen.findByText('Verhoeff Tuning')).toBeInTheDocument();
  });
});
